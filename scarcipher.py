#!/usr/bin/env python3
"""
SCARCIPHER - Classical & Modern Encryption/Decryption Toolkit for Learning

Pure Python 3 standard library. No dependencies, no network.
Caesar, Playfair, Hill, DES, 3DES and AES implemented from scratch for
education. Classical ciphers, DES and ECB mode are INSECURE: study them,
do not protect real data with them.
Made by Zenoth - https://www.linkedin.com/in/omar-abdulaziz-a092b8373
"""

import argparse
import base64
import binascii
import os
import json
import secrets
import sys

VERSION = "1.1.0"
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
    print(grey("        Classical & Modern Cipher Toolkit  v" + VERSION))
    print(grey("        " + CREDIT + "  ·  " + LINKEDIN))
    print()


def warn(msg):
    print(yellow("[!] " + msg))


def ok(msg):
    print(green("[+] " + msg))


def err(msg):
    print(red("[x] " + msg))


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
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 0x01)
        coln = (six >> 1) & 0x0F
        out = (out << 4) | _SBOX[i][row][coln]
    return _permute(out, _P, 32)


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
    l = (b >> 32) & 0xFFFFFFFF
    r = b & 0xFFFFFFFF
    for k in (reversed(subkeys) if decrypt else subkeys):
        l, r = r, l ^ _des_f(r, k)
    return _permute((r << 32) | l, _FP, 64).to_bytes(8, "big")


def des_encrypt_block(block8, key8):
    return _des_block(block8, _des_subkeys(key8), decrypt=False)


def des_decrypt_block(block8, key8):
    return _des_block(block8, _des_subkeys(key8), decrypt=True)


def triple_des_keys(key):
    if len(key) == 16:
        return key[:8], key[8:16], key[:8]
    if len(key) == 24:
        return key[:8], key[8:16], key[16:24]
    raise ValueError("3DES key must be 16 or 24 bytes")


def tdes_encrypt_block(block8, key):
    k1, k2, k3 = triple_des_keys(key)
    b = _des_block(block8, _des_subkeys(k1), decrypt=False)
    b = _des_block(b, _des_subkeys(k2), decrypt=True)
    return _des_block(b, _des_subkeys(k3), decrypt=False)


def tdes_decrypt_block(block8, key):
    k1, k2, k3 = triple_des_keys(key)
    b = _des_block(block8, _des_subkeys(k3), decrypt=True)
    b = _des_block(b, _des_subkeys(k2), decrypt=False)
    return _des_block(b, _des_subkeys(k1), decrypt=True)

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
    s = [block16[i] ^ rks[0][i] for i in range(16)]
    for rnd in range(1, nr):
        s = [_AES_SBOX[b] for b in s]
        _aes_shift_rows(s)
        _aes_mix_columns(s)
        s = [s[i] ^ rks[rnd][i] for i in range(16)]
    s = [_AES_SBOX[b] for b in s]
    _aes_shift_rows(s)
    s = [s[i] ^ rks[nr][i] for i in range(16)]
    return bytes(s)


def aes_decrypt_block(block16, key):
    rks, nr = _aes_key_expansion(key)
    s = [block16[i] ^ rks[nr][i] for i in range(16)]
    for rnd in range(nr - 1, 0, -1):
        _aes_inv_shift_rows(s)
        s = [_AES_INV_SBOX[b] for b in s]
        s = [s[i] ^ rks[rnd][i] for i in range(16)]
        _aes_inv_mix_columns(s)
    _aes_inv_shift_rows(s)
    s = [_AES_INV_SBOX[b] for b in s]
    s = [s[i] ^ rks[0][i] for i in range(16)]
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
    out = []
    if mode == "ecb":
        for i in range(0, len(data), bs):
            out.append(fn(data[i:i + bs], key))
    else:
        if iv is None or len(iv) != bs:
            raise ValueError("CBC mode needs an IV of %d bytes" % bs)
        prev = iv
        for i in range(0, len(data), bs):
            block = data[i:i + bs]
            if decrypt:
                out.append(dec(block, key))
                out[-1] = bytes(a ^ b for a, b in zip(out[-1], prev))
                prev = block
            else:
                x = bytes(a ^ b for a, b in zip(block, prev))
                prev = enc(x, key)
                out.append(prev)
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
    if decrypt:
        shift = -shift
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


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
    out = []
    for a, b in _playfair_prepare(text, ij):
        r1, c1 = _playfair_pos(square, a)
        r2, c2 = _playfair_pos(square, b)
        if r1 == r2:
            step = -1 if decrypt else 1
            out.append(square[r1][(c1 + step) % 5])
            out.append(square[r2][(c2 + step) % 5])
        elif c1 == c2:
            step = -1 if decrypt else 1
            out.append(square[(r1 + step) % 5][c1])
            out.append(square[(r2 + step) % 5][c2])
        else:
            out.append(square[r1][c2])
            out.append(square[r2][c1])
    return "".join(out)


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
    m = _mat_inv_mod26(matrix) if decrypt else [row[:] for row in matrix]
    nums = [ord(ch) - 65 for ch in text.upper() if ch.isalpha()]
    if not nums:
        raise ValueError("Hill needs at least one letter of input")
    while len(nums) % n:
        nums.append(23)  # pad with X
    out = []
    for i in range(0, len(nums), n):
        block = nums[i:i + n]
        for r in range(n):
            out.append(chr(sum(m[r][c] * block[c] for c in range(n)) % 26 + 65))
    return "".join(out)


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
    return checks


# ----------------------------------------------------------------------------
# Engine: run one encrypt/decrypt request from parsed options
# ----------------------------------------------------------------------------

CLASSICAL_NOTE = ("classical cipher: educational only, trivially broken")
DES_NOTE = "DES is broken (56-bit key): educational only"
TDES_NOTE = "3DES is deprecated (Sweet32): prefer AES"
ECB_NOTE = "ECB mode leaks patterns: educational only, use CBC or better"


def run_job(op, opts):
    """op is 'encrypt' or 'decrypt'; opts is a dict of parameters."""
    algo = opts["algo"]
    decrypt = op == "decrypt"
    warnings = []
    if algo in ("caesar", "playfair", "hill"):
        raw = opts["input_text"]
        if algo == "caesar":
            result = caesar(raw, opts["shift"], decrypt)
            warnings.append(CLASSICAL_NOTE)
        elif algo == "playfair":
            result = playfair(raw, opts["keyword"], opts.get("ij", "i"), decrypt)
            warnings.append(CLASSICAL_NOTE)
        else:
            result = hill(raw, opts["matrix"], decrypt)
            warnings.append(CLASSICAL_NOTE)
        return {"algorithm": algo, "operation": op, "result": result,
                "format": "text", "warnings": warnings}

    key = make_key(algo, opts["key"], opts.get("key_format", "hex"),
                   opts.get("keybits"), warnings)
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
    if decrypt:
        plain = unpad(block_crypt(data, algo, key, mode, iv, True), bs, padding)
        out_fmt = opts.get("out_format", "text")
        result = encode_output(plain, out_fmt)
        shown = result
    else:
        ct = block_crypt(pad(data, bs, padding), algo, key, mode, iv, False)
        out_fmt = opts.get("out_format", "hex")
        result = encode_output(ct, out_fmt)
        shown = result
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


def interactive():
    print_banner()
    print(grey("Interactive mode. Answer the questions; press Enter for the")
           )
    print(grey("default shown in brackets. Ctrl+C to quit."))
    print()
    op_idx = _ask_choice("What do you want to do?", ["Encrypt", "Decrypt"])
    op = "encrypt" if op_idx == 1 else "decrypt"
    algo_idx = _ask_choice(
        "Pick an algorithm:",
        ["Caesar  (shift cipher, educational)",
         "Playfair (digraph substitution, educational)",
         "Hill     (matrix cipher, educational)",
         "DES      (broken, educational)",
         "3DES     (deprecated)",
         "AES      (modern standard)"])
    algo = ["caesar", "playfair", "hill", "des", "3des", "aes"][algo_idx - 1]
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
    res = run_job(op, opts)
    print_result(res)


# ----------------------------------------------------------------------------
# Help text and argparse CLI
# ----------------------------------------------------------------------------

HELP_TEXT = """\
NAME
    scarcipher - classical & modern encryption/decryption toolkit
    (Caesar, Playfair, Hill, DES, 3DES, AES) for learning and labs.

SYNOPSIS
    scarcipher                          interactive wizard
    scarcipher encrypt|decrypt [options] [INPUT]
    command ... | scarcipher encrypt [options]
    scarcipher list | test

DESCRIPTION
    SCARCIPHER encrypts and decrypts text with six ciphers. In
    interactive mode it asks: encrypt or decrypt, which algorithm, then
    exactly the inputs that algorithm needs. Caesar, Playfair, Hill, DES
    and 3DES are implemented from scratch in pure Python, and so is AES
    (S-boxes computed in GF(2^8)); everything is verified against the
    official FIPS/NIST test vectors (run: scarcipher test).

    WARNING: Caesar, Playfair and Hill are historical toys, DES is
    broken and ECB mode leaks patterns. They are here to LEARN how
    ciphers work. Protect real data with AES in CBC mode at minimum,
    preferably an AEAD mode from a vetted library.

COMMANDS
    encrypt       Encrypt INPUT
    decrypt       Decrypt INPUT
    interactive   Ask every question step by step (default)
    list          List algorithms and what each one needs
    test          Run known-answer tests against official vectors

ALGORITHM OPTIONS
    --algo NAME        caesar | playfair | hill | des | 3des | aes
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

GENERAL OPTIONS
    -f, --file PATH    Read input from a file instead of an argument
    -o, --output PATH  Write the result to a file
    --json             Machine-readable JSON output
    --no-color         Disable colored output
    -v, --version      Version
    -h, --help         This help

EXAMPLES
    scarcipher encrypt --algo caesar --shift 3 "HELLO"
    scarcipher decrypt --algo playfair --keyword MONARCHY "GATLMZCLRQXA"
    scarcipher encrypt --algo hill --matrix "6,24,1;13,16,10;20,17,15" "ACT"
    scarcipher encrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \\
        --mode cbc --out-format base64 "meet me at midnight"
    scarcipher decrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \\
        --mode cbc --iv <iv-from-encrypt> --in-format base64 "<blob>"
    echo "top secret" | scarcipher encrypt --algo des \\
        --key 133457799bbcdff1 --mode ecb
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
"""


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
                                 "des", "3des", "aes"])
        sp.add_argument("--shift", type=int, default=3)
        sp.add_argument("--keyword", default="")
        sp.add_argument("--ij", choices=["i", "j"], default="i")
        sp.add_argument("--matrix", default="")
        sp.add_argument("--key", default="")
        sp.add_argument("--key-format", choices=["hex", "text", "base64"],
                        default="hex")
        sp.add_argument("--keybits", type=int, choices=[128, 192, 256],
                        default=256)
        sp.add_argument("--mode", choices=["ecb", "cbc"], default="cbc")
        sp.add_argument("--iv", default="")
        sp.add_argument("--padding", choices=["pkcs7", "zeros", "none"],
                        default="pkcs7")
        sp.add_argument("--in-format", choices=["text", "hex", "base64"],
                        default="text")
        sp.add_argument("--out-format", choices=["text", "hex", "base64"], default=None)
        sp.add_argument("-f", "--file", default="")
        sp.add_argument("-o", "--output", default="")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--no-color", action="store_true")
    for name in ("interactive", "list", "test"):
        sp = sub.add_parser(name)
        sp.add_argument("--no-color", action="store_true")
    return p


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
    if getattr(args, "no_color", False) or not sys.stdout.isatty():
        if getattr(args, "no_color", False):
            USE_COLOR = False
    if args.command in (None, "interactive"):
        try:
            interactive()
        except (KeyboardInterrupt, EOFError):
            print()
            return 130
        except (ValueError, OSError) as e:
            err(str(e))
            return 2
        return 0
    if args.command == "list":
        print_banner()
        sys.stdout.write(LIST_TEXT)
        return 0
    if args.command == "test":
        print_banner()
        failed = 0
        for name, passed, got, want in self_test():
            if passed:
                ok("%-24s PASS" % name)
            else:
                failed += 1
                err("%-24s FAIL got=%s want=%s" % (name, got, want))
        print()
        print(grey("%d checks, %d failed" %
                   (len(self_test()), failed)))
        return 1 if failed else 0
    # encrypt / decrypt
    if not args.algo:
        err("--algo is required (or run scarcipher with no arguments "
            "for interactive mode)")
        return 2
    if args.no_color:
        USE_COLOR = False
    input_text = args.input
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                input_text = fh.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            err("cannot read %s: %s" % (args.file, getattr(exc, "strerror", None) or "not a UTF-8 text file"))
            return 2
    elif input_text is None:
        if not sys.stdin.isatty():
            input_text = sys.stdin.read().strip()
        else:
            err("no input: pass INPUT, --file, or pipe on stdin")
            return 2
    opts = {"algo": args.algo, "input_text": input_text,
            "shift": args.shift, "keyword": args.keyword, "ij": args.ij,
            "key": args.key, "key_format": args.key_format,
            "keybits": args.keybits, "mode": args.mode,
            "padding": args.padding, "in_format": args.in_format}
    try:
        if args.out_format:
            opts["out_format"] = args.out_format
        if args.matrix:
            opts["matrix"] = parse_matrix(args.matrix)
        if args.iv:
            opts["iv"] = _friendly_hex(args.iv, "the IV")
        res = run_job(args.command, opts)
    except (ValueError, binascii.Error) as e:
        err(str(e))
        return 2
    if args.json:
        res = dict(res)
        print(json.dumps(res, indent=2))
    else:
        print_result(res)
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

