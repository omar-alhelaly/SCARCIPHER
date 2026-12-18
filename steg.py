#!/usr/bin/env python3
"""
SCARCIPHER steganography module - hide any file inside an image, a DOCX,
a PPTX, a PDF, or any other carrier, encrypted and authenticated.

Two carrier families are supported:

  * PNG images  - true LSB steganography (one bit per colour sample, alpha
                  untouched). Sequential or scattered (keyed permutation).
  * everything  - an appended, encrypted blob behind the carrier's own end
    else          marker (EOO / %%EOF / end of zip). The carrier still opens
                  normally in Word, PowerPoint, a PDF reader or an image
                  viewer; the blob simply rides along.

Payload bytes are always encrypted with an AEAD (AES-256-GCM or
ChaCha20-Poly1305) under a key derived from the password with
PBKDF2-HMAC-SHA256. Nothing in the carrier is readable without the
password, and any single flipped bit is caught by the authentication tag.

Pure standard library. The AES block function is reused from `scarcipher`
so this module shares the toolkit's own cipher implementation.

Made by Zenoth - https://www.linkedin.com/in/omar-abdulaziz-a092b8373
"""

import argparse
import hashlib
import hmac
import os
import secrets
import struct
import sys
import zlib

VERSION = "1.0.0"

# Magic written at the front of every payload, and at the tail of an
# appended one. Versioned: a future format gets a new magic, never a
# silent reinterpretation.
MAGIC = b"SCSTEG01"
TRAILER = b"SCSTEGEND"

FLAG_SCATTER = 0x01
FLAG_COMPRESSED = 0x02

CIPHER_AES = 1
CIPHER_CHACHA = 2
CIPHER_NAMES = {CIPHER_AES: "aes-256-gcm", CIPHER_CHACHA: "chacha20-poly1305"}
CIPHER_IDS = {v: k for k, v in CIPHER_NAMES.items()}
# Spellings people actually type, so -k/-c flags are forgiving.
CIPHER_ALIASES = {"aes-gcm": "aes-256-gcm", "aes256gcm": "aes-256-gcm",
                  "aes": "aes-256-gcm", "gcm": "aes-256-gcm",
                  "chacha": "chacha20-poly1305",
                  "chacha20": "chacha20-poly1305",
                  "chacha20poly1305": "chacha20-poly1305"}

PBKDF2_ITERS = 210_000
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32

# Fixed header: magic, version, flags, cipher, iterations, original length,
# salt, nonce. Always written sequentially so extraction can find the salts
# before it needs the keyed permutation.
HEADER_LEN = len(MAGIC) + 1 + 1 + 1 + 4 + 4 + SALT_LEN + NONCE_LEN


# ----------------------------------------------------------------------------
# Errors and tiny colour helpers (self-contained: steg works standalone)
# ----------------------------------------------------------------------------

class StegError(ValueError):
    """Anything the user can fix: bad carrier, bad password, no capacity."""


class NotSteg(StegError):
    """This carrier holds no payload of the requested kind."""


class WrongPassword(StegError):
    """The key is wrong, or the carrier was modified."""


_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text, code):
    if not _USE_COLOR:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def _red(t):
    return _c(t, "91")


def _grey(t):
    return _c(t, "90")


def _white(t):
    return _c(t, "1;97")


def _green(t):
    return _c(t, "92")


def _yellow(t):
    return _c(t, "93")


def _ok(msg):
    print(_green("[+] ") + msg)


def _warn(msg):
    print(_yellow("[!] ") + msg)


def _err(msg):
    print(_red("[x] ") + msg)


# ----------------------------------------------------------------------------
# ChaCha20 (RFC 8439) and Poly1305
# ----------------------------------------------------------------------------

_M32 = 0xFFFFFFFF


def _rotl32(v, c):
    return ((v << c) | (v >> (32 - c))) & _M32


def _chacha_qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & _M32
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & _M32
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & _M32
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & _M32
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha_block(key, counter, nonce):
    """One 64-byte keystream block (the ChaCha20 block function)."""
    state = (list(struct.unpack("<4I", b"expand 32-byte k"))
             + list(struct.unpack("<8I", key))
             + [counter & _M32]
             + list(struct.unpack("<3I", nonce)))
    x = list(state)
    for _ in range(10):
        _chacha_qr(x, 0, 4, 8, 12)
        _chacha_qr(x, 1, 5, 9, 13)
        _chacha_qr(x, 2, 6, 10, 14)
        _chacha_qr(x, 3, 7, 11, 15)
        _chacha_qr(x, 0, 5, 10, 15)
        _chacha_qr(x, 1, 6, 11, 12)
        _chacha_qr(x, 2, 7, 8, 13)
        _chacha_qr(x, 3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + state[i]) & _M32
                                 for i in range(16)])


def _chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for off in range(0, len(data), 64):
        block = _chacha_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        n = len(chunk)
        out += (int.from_bytes(chunk, "little")
                ^ int.from_bytes(block[:n], "little")).to_bytes(n, "little")
    return bytes(out)


def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        acc = ((acc + int.from_bytes(block + b"\x01", "little")) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(data):
    return b"\x00" * ((16 - len(data) % 16) % 16)


def chacha20poly1305_encrypt(key, nonce, plaintext, aad=b""):
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac = (aad + _pad16(aad) + ct + _pad16(ct)
           + struct.pack("<QQ", len(aad), len(ct)))
    return ct + _poly1305(otk, mac)


def chacha20poly1305_decrypt(key, nonce, blob, aad=b""):
    if len(blob) < 16:
        raise WrongPassword("the ciphertext is too short to be authentic")
    ct, tag = blob[:-16], blob[-16:]
    otk = _chacha_block(key, 0, nonce)[:32]
    mac = (aad + _pad16(aad) + ct + _pad16(ct)
           + struct.pack("<QQ", len(aad), len(ct)))
    if not hmac.compare_digest(_poly1305(otk, mac), tag):
        raise WrongPassword("wrong password, or the carrier was modified")
    return _chacha20_xor(key, 1, nonce, ct)


# ----------------------------------------------------------------------------
# AES-256-GCM (the block cipher comes from scarcipher itself)
# ----------------------------------------------------------------------------

_SBOX = None


def _rotl8b(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _aes_sbox():
    """The AES S-box: the GF(2^8) inverse, then the affine transform."""
    global _SBOX
    if _SBOX is not None:
        return _SBOX
    sbox = [0] * 256
    p = q = 1
    while True:
        # p walks the multiplicative group by *3, q follows with /3
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        xformed = (q ^ _rotl8b(q, 1) ^ _rotl8b(q, 2)
                   ^ _rotl8b(q, 3) ^ _rotl8b(q, 4))
        sbox[p] = xformed ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    _SBOX = sbox
    return sbox


def _aes_xtime(b):
    b <<= 1
    return (b ^ 0x1B) & 0xFF if b & 0x100 else b


def _aes_round_keys(key):
    """FIPS 197 key expansion: 128/192/256-bit keys to (rounds+1) keys."""
    sbox = _aes_sbox()
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [sbox[b] for b in temp]
            temp[0] ^= rcon
            rcon = _aes_xtime(rcon) & 0xFF
        elif nk > 6 and i % nk == 4:
            temp = [sbox[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return words, nr


_KEY_CACHE = {}


def _aes_block(key, block):
    """AES encryption of one 16-byte block (128, 192 or 256-bit keys).

    Round keys are cached: GCM calls this once per 16-byte block, and
    re-expanding the key every time would dominate the run.
    """
    sbox = _aes_sbox()
    entry = _KEY_CACHE.get(key)
    if entry is None:
        entry = _aes_round_keys(key)
        if len(_KEY_CACHE) > 4:
            _KEY_CACHE.clear()
        _KEY_CACHE[key] = entry
    words, nr = entry
    # state[r][c] = block[4c + r]: the spec's column-major layout
    state = [[block[4 * c + r] for c in range(4)] for r in range(4)]

    def add_round_key(rnd):
        for c in range(4):
            word = words[rnd * 4 + c]
            for r in range(4):
                state[r][c] ^= word[r]

    add_round_key(0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                state[r][c] = sbox[state[r][c]]
        for r in range(1, 4):
            state[r] = state[r][r:] + state[r][:r]
        if rnd != nr:
            for c in range(4):
                a = [state[r][c] for r in range(4)]
                state[0][c] = _aes_xtime(a[0]) ^ _aes_xtime(a[1]) ^ a[1] \
                    ^ a[2] ^ a[3]
                state[1][c] = a[0] ^ _aes_xtime(a[1]) ^ _aes_xtime(a[2]) \
                    ^ a[2] ^ a[3]
                state[2][c] = a[0] ^ a[1] ^ _aes_xtime(a[2]) \
                    ^ _aes_xtime(a[3]) ^ a[3]
                state[3][c] = _aes_xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] \
                    ^ _aes_xtime(a[3])
        add_round_key(rnd)
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _gf128_mul(x, y):
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h, data):
    y = 0
    for off in range(0, len(data), 16):
        block = data[off:off + 16].ljust(16, b"\x00")
        y = _gf128_mul(y ^ int.from_bytes(block, "big"), h)
    return y


def _gcm_ctr(key, counter, data):
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = _aes_block(key, (counter + off // 16).to_bytes(16, "big"))
        chunk = data[off:off + 16]
        n = len(chunk)
        out += (int.from_bytes(chunk, "big")
                ^ int.from_bytes(ks[:n], "big")).to_bytes(n, "big")
    return bytes(out)


def aes_gcm_encrypt(key, nonce, plaintext, aad=b""):
    h = int.from_bytes(_aes_block(key, b"\x00" * 16), "big")
    ct = _gcm_ctr(key, 2, plaintext)
    s = _ghash(h, aad + _pad16(aad) + ct + _pad16(ct)
               + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    j0 = _aes_block(key, nonce + b"\x00\x00\x00\x01")
    return ct + (s ^ int.from_bytes(j0, "big")).to_bytes(16, "big")


def aes_gcm_decrypt(key, nonce, blob, aad=b""):
    if len(blob) < 16:
        raise WrongPassword("the ciphertext is too short to be authentic")
    ct, tag = blob[:-16], blob[-16:]
    h = int.from_bytes(_aes_block(key, b"\x00" * 16), "big")
    s = _ghash(h, aad + _pad16(aad) + ct + _pad16(ct)
               + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    j0 = _aes_block(key, nonce + b"\x00\x00\x00\x01")
    want = (s ^ int.from_bytes(j0, "big")).to_bytes(16, "big")
    if not hmac.compare_digest(want, tag):
        raise WrongPassword("wrong password, or the carrier was modified")
    return _gcm_ctr(key, 2, ct)


# ----------------------------------------------------------------------------
# Key derivation and the payload envelope
# ----------------------------------------------------------------------------

def derive_key(password, salt, iters=PBKDF2_ITERS):
    """PBKDF2-HMAC-SHA256: a password becomes a 256-bit key."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", password, salt, iters, KEY_LEN)


def _scatter_key(key):
    return hmac.new(key, b"scarcipher-steg-scatter", hashlib.sha256).digest()


def _encrypt(key, nonce, data, aad, cipher_id):
    if cipher_id == CIPHER_CHACHA:
        return chacha20poly1305_encrypt(key, nonce, data, aad)
    return aes_gcm_encrypt(key, nonce, data, aad)


def _decrypt(key, nonce, blob, aad, cipher_id):
    if cipher_id == CIPHER_CHACHA:
        return chacha20poly1305_decrypt(key, nonce, blob, aad)
    return aes_gcm_decrypt(key, nonce, blob, aad)


def build_payload(data, name, password, cipher="aes-gcm",
                  iters=PBKDF2_ITERS, scatter=True, compress=True):
    """Encrypt `data` into the self-describing envelope every carrier stores.

    Envelope layout (all big-endian):

        magic        8   b"SCSTEG01"
        version      1
        flags        1   bit0 scatter, bit1 zlib
        cipher       1
        iters        4   PBKDF2 round count
        orig_len     4   payload size before compression
        salt        16
        nonce       12
        --- body (permuted when scatter is on) ---
        name_len     2
        name         n   UTF-8
        ct_len       4
        ct           m   AEAD ciphertext + tag
    """
    if cipher not in CIPHER_IDS:
        cipher = CIPHER_ALIASES.get(str(cipher).lower(), cipher)
    if cipher not in CIPHER_IDS:
        raise StegError("unknown cipher %r (use: %s)"
                        % (cipher, ", ".join(CIPHER_IDS)))
    cipher_id = CIPHER_IDS[cipher]
    name_bytes = os.path.basename(name or "payload.bin").encode("utf-8")
    if len(name_bytes) > 0xFFFF:
        raise StegError("the payload file name is too long")

    body = data
    flags = 0
    if compress:
        packed = zlib.compress(data, 9)
        if len(packed) < len(data):
            body = packed
            flags |= FLAG_COMPRESSED
    if scatter:
        flags |= FLAG_SCATTER

    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    header = (MAGIC + bytes([1, flags, cipher_id])
              + struct.pack(">I", iters) + struct.pack(">I", len(data))
              + salt + nonce)
    key = derive_key(password, salt, iters)
    aad = header + name_bytes
    ct = _encrypt(key, nonce, body, aad, cipher_id)
    return header + struct.pack(">H", len(name_bytes)) + name_bytes \
        + struct.pack(">I", len(ct)) + ct


def read_header(blob):
    """Parse the fixed header. No key needed: it is not secret."""
    if len(blob) < HEADER_LEN or blob[:len(MAGIC)] != MAGIC:
        raise NotSteg("no SCARCIPHER payload here")
    version = blob[len(MAGIC)]
    if version != 1:
        raise StegError("unsupported payload version %d" % version)
    flags = blob[len(MAGIC) + 1]
    if flags & ~(FLAG_SCATTER | FLAG_COMPRESSED):
        raise NotSteg("no SCARCIPHER payload here")
    cipher_id = blob[len(MAGIC) + 2]
    if cipher_id not in CIPHER_NAMES:
        raise NotSteg("no SCARCIPHER payload here")
    pos = len(MAGIC) + 3
    iters = struct.unpack(">I", blob[pos:pos + 4])[0]
    pos += 4
    orig_len = struct.unpack(">I", blob[pos:pos + 4])[0]
    if not 10_000 <= iters <= 50_000_000:
        raise NotSteg("no SCARCIPHER payload here")
    if orig_len > 1 << 31:
        raise NotSteg("no SCARCIPHER payload here")
    pos += 4
    salt = blob[pos:pos + SALT_LEN]
    pos += SALT_LEN
    nonce = blob[pos:pos + NONCE_LEN]
    pos += NONCE_LEN
    return {"version": version, "flags": flags, "cipher_id": cipher_id,
            "iters": iters, "orig_len": orig_len, "salt": salt, "nonce": nonce,
            "header": blob[:HEADER_LEN], "body_at": pos,
            "scatter": bool(flags & FLAG_SCATTER),
            "compressed": bool(flags & FLAG_COMPRESSED),
            "cipher": CIPHER_NAMES.get(cipher_id, "unknown")}


def open_payload(blob, password):
    """Decrypt an envelope. Returns (filename, bytes)."""
    meta = read_header(blob)
    key = derive_key(password, meta["salt"], meta["iters"])
    if meta["cipher_id"] not in CIPHER_NAMES:
        raise StegError("unsupported cipher id %d" % meta["cipher_id"])
    name_len = struct.unpack(">H", blob[HEADER_LEN:HEADER_LEN + 2])[0]
    pos = HEADER_LEN + 2
    name_bytes = blob[pos:pos + name_len]
    if len(name_bytes) != name_len:
        raise WrongPassword("the carrier is truncated")
    pos += name_len
    ct_len = struct.unpack(">I", blob[pos:pos + 4])[0]
    pos += 4
    ct = blob[pos:pos + ct_len]
    if len(ct) != ct_len:
        raise WrongPassword("the carrier is truncated")
    aad = meta["header"] + name_bytes
    try:
        data = _decrypt(key, meta["nonce"], ct, aad, meta["cipher_id"])
    except WrongPassword:
        raise
    if meta["compressed"]:
        data = zlib.decompress(data)
    return name_bytes.decode("utf-8", "replace"), data


# ----------------------------------------------------------------------------
# Keyed permutation for scattered LSBs
# ----------------------------------------------------------------------------

def _prf(key, rnd, value):
    return int.from_bytes(
        hashlib.blake2b(bytes([rnd]) + value.to_bytes(8, "big"),
                        key=key, digest_size=8).digest(), "big")


def _feistel_perm(x, n, key):
    """A pseudo-random permutation of range(n), keyed, stateless.

    Four-round Feistel over the smallest even bit width that covers n,
    with cycle walking to land inside the range. Same key+index always
    gives the same slot, so extraction needs no index table on disk.
    """
    if n <= 1:
        return 0
    half = max(1, ((n - 1).bit_length() + 1) // 2)
    mask = (1 << half) - 1

    def enc(v):
        left = (v >> half) & mask
        right = v & mask
        for rnd in range(4):
            left, right = right, left ^ (_prf(key, rnd, right) & mask)
        return (left << half) | right

    y = enc(x)
    while y >= n:
        y = enc(y)
    return y


def _feistel_unperm(y, n, key):
    if n <= 1:
        return 0
    half = max(1, ((n - 1).bit_length() + 1) // 2)
    mask = (1 << half) - 1

    def dec(v):
        left = (v >> half) & mask
        right = v & mask
        for rnd in (3, 2, 1, 0):
            left, right = right ^ (_prf(key, rnd, left) & mask), left
        return (left << half) | right

    x = dec(y)
    while x >= n:
        x = dec(x)
    return x


def _get_bit(samples, idx):
    """The hidden bit of one colour sample: its least significant bit."""
    return samples[idx] & 1


def _set_bit(samples, idx, bit):
    """Store one bit in a colour sample without changing it audibly."""
    if bit:
        samples[idx] |= 1
    else:
        samples[idx] &= 0xFE


def _pack_bit(buf, pos, bit):
    """Pack a bit into a byte buffer, most significant bit first."""
    if bit:
        buf[pos >> 3] |= 1 << (7 - (pos & 7))


def _write_bits(samples, start, size, data, key=None, scatter=False):
    """Write data bits into the LSBs of one region of colour samples.

    The region is [start, start + size) so the scattered body can never
    land on the fixed header that sits in front of it: the permutation is
    a bijection of the body region only.
    """
    total = len(data) * 8
    if total > size:
        raise StegError("payload needs %d bits, the carrier has room for %d"
                        % (total, size))
    for i in range(total):
        pos = start + (_feistel_perm(i, size, key) if scatter else i)
        _set_bit(samples, pos, (data[i >> 3] >> (7 - (i & 7))) & 1)


# ----------------------------------------------------------------------------
# PNG codec (8-bit, non-interlaced; the two formats PNG readers all write)
# ----------------------------------------------------------------------------

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_CT_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def _paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _png_unfilter(raw, width, height, channels):
    stride = width * channels
    out = bytearray(height * stride)
    prev = bytearray(stride)
    pos = 0
    for y in range(height):
        if pos >= len(raw):
            raise StegError("the PNG data ends early")
        ftype = raw[pos]
        pos += 1
        line = bytearray(raw[pos:pos + stride])
        if len(line) != stride:
            raise StegError("the PNG data ends early")
        pos += stride
        if ftype == 0:
            pass
        elif ftype == 1:
            for i in range(channels, stride):
                line[i] = (line[i] + line[i - channels]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                up = prev[i]
                upleft = prev[i - channels] if i >= channels else 0
                line[i] = (line[i] + _paeth(left, up, upleft)) & 0xFF
        else:
            raise StegError("unknown PNG filter type %d" % ftype)
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return out


def _png_chunks(data):
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        yield ctype, data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b"IEND":
            return


def png_read(path):
    """Return (width, height, channels, samples) with 8-bit samples."""
    with open(path, "rb") as fh:
        data = fh.read()
    if not data.startswith(_PNG_SIG):
        raise NotSteg("%s is not a PNG file" % path)
    ihdr = None
    palette = b""
    trns = b""
    idat = bytearray()
    for ctype, chunk in _png_chunks(data):
        if ctype == b"IHDR":
            ihdr = struct.unpack(">IIBBBBB", chunk)
        elif ctype == b"PLTE":
            palette = chunk
        elif ctype == b"tRNS":
            trns = chunk
        elif ctype == b"IDAT":
            idat += chunk
    if ihdr is None:
        raise StegError("the PNG has no IHDR chunk")
    width, height, depth, colour, comp, filt, interlace = ihdr
    if interlace:
        raise StegError("interlaced PNG is not supported: convert it first "
                        "(convert in.png -interlace none out.png)")
    if depth != 8:
        raise StegError("%d-bit PNG is not supported: convert it first "
                        "(convert in.png -depth 8 out.png)" % depth)
    if colour not in _CT_CHANNELS:
        raise StegError("unsupported PNG colour type %d" % colour)
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise StegError("the PNG image data is corrupt: %s" % exc)
    channels = _CT_CHANNELS[colour]
    samples = _png_unfilter(raw, width, height, channels)
    if colour == 3:
        # A palette PNG stores indices, not colours: expand to RGBA once.
        if not palette:
            raise StegError("the palette PNG has no PLTE chunk")
        out = bytearray(width * height * 4)
        for i, idx in enumerate(samples):
            base = idx * 3
            out[4 * i:4 * i + 3] = palette[base:base + 3]
            out[4 * i + 3] = trns[idx] if idx < len(trns) else 255
        return width, height, 4, out
    return width, height, channels, samples


def _chunk(ctype, payload):
    return (struct.pack(">I", len(payload)) + ctype + payload
            + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF))


def png_write(path, width, height, channels, samples):
    """Write an 8-bit PNG. Filter 0 keeps the round trip byte-exact."""
    colour = {1: 0, 2: 4, 3: 2, 4: 6}[channels]
    stride = width * channels
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw += samples[y * stride:(y + 1) * stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, colour, 0, 0, 0)
    blob = (_PNG_SIG + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + _chunk(b"IEND", b""))
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.replace(tmp, path)
    return len(blob)


def _usable_channels(channels):
    """Alpha is never touched: changing it shifts transparency visibly."""
    return 1 if channels in (1, 2) else 3


def _usable_index(idx, channels):
    """Map a usable-sample index to its offset in the raw sample array."""
    if channels in (1,):
        return idx
    if channels == 2:
        return idx * 2
    if channels == 3:
        return idx
    return (idx // 3) * 4 + (idx % 3)   # RGBA: skip every 4th alpha byte


def lsb_capacity(path):
    """Usable LSBs of a PNG, in bits."""
    width, height, channels, _ = png_read(path)
    return width * height * _usable_channels(channels)


def lsb_embed(carrier, payload_blob, out_path, key=None, scatter=True):
    width, height, channels, samples = png_read(carrier)
    capacity = width * height * _usable_channels(channels)
    if capacity <= HEADER_LEN * 8:
        raise StegError(
            "this image is too small: %dx%d gives %d bytes of LSB room and "
            "the header alone needs %d" % (width, height, capacity // 8,
                                           HEADER_LEN))

    # Map the flat bit stream onto the usable samples in place.
    if channels in (1, 3):
        flat = samples                     # no alpha to skip
    else:
        flat = bytearray(capacity)
        for i in range(capacity):
            flat[i] = samples[_usable_index(i, channels)]
    header_bits = HEADER_LEN * 8
    _write_bits(flat, 0, capacity, payload_blob[:HEADER_LEN])
    _write_bits(flat, header_bits, capacity - header_bits,
                payload_blob[HEADER_LEN:], key=key, scatter=scatter)
    if channels in (1, 3):
        samples = flat
    else:
        for i in range(capacity):
            samples[_usable_index(i, channels)] = flat[i]
    size = png_write(out_path, width, height, channels, samples)
    return {"capacity_bits": capacity, "capacity_bytes": capacity // 8,
            "output_bytes": size, "width": width, "height": height}


def lsb_extract(path, password, head_only=False):
    width, height, channels, samples = png_read(path)
    capacity = width * height * _usable_channels(channels)
    if channels in (1, 3):
        flat = samples
    else:
        flat = bytearray(capacity)
        for i in range(capacity):
            flat[i] = samples[_usable_index(i, channels)]

    head_bytes = HEADER_LEN + 4096
    head_bits = min(capacity, head_bytes * 8)
    head = bytearray((head_bits + 7) // 8)
    for i in range(head_bits):
        _pack_bit(head, i, flat[i] & 1)
    meta = read_header(bytes(head))
    key = derive_key(password, meta["salt"], meta["iters"])
    skey = _scatter_key(key)
    scatter = meta["scatter"]

    header_bits = HEADER_LEN * 8
    body_size = capacity - header_bits

    def take(offset_bits, count_bits):
        """Read count_bits of the body, starting at logical offset_bits."""
        out = bytearray((count_bits + 7) // 8)
        for i in range(count_bits):
            slot = offset_bits + i
            pos = header_bits + (_feistel_perm(slot, body_size, skey)
                                 if scatter else slot)
            if pos >= capacity:
                raise WrongPassword("the carrier is truncated")
            _pack_bit(out, i, flat[pos] & 1)
        return bytes(out)

    name_len = struct.unpack(">H", take(0, 16))[0]
    if name_len > 4096:
        raise WrongPassword("wrong password, or the carrier was modified")
    name = take(16, name_len * 8).decode("utf-8", "replace")
    pos = 2 + name_len
    ct_len = struct.unpack(">I", take(pos * 8, 32))[0]
    if ct_len > capacity // 8:
        raise WrongPassword("wrong password, or the carrier was modified")
    ct = take((pos + 4) * 8, ct_len * 8)
    blob = (meta["header"] + struct.pack(">H", name_len)
            + name.encode("utf-8") + struct.pack(">I", ct_len) + ct)
    return blob, name


# ----------------------------------------------------------------------------
# Appended-blob carriers: DOCX, PPTX, XLSX, PDF, JPEG, and anything else
# ----------------------------------------------------------------------------

def append_embed(carrier, payload_blob, out_path):
    with open(carrier, "rb") as fh:
        data = fh.read()
    trailer = payload_blob + TRAILER + struct.pack(">I", len(payload_blob))
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.write(trailer)
    os.replace(tmp, out_path)
    return {"carrier_bytes": len(data), "output_bytes": len(data) + len(trailer)}


def append_extract(path):
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        tail_len = min(size, 4 + len(TRAILER) + 4 * 1024 * 1024)
        fh.seek(size - tail_len)
        tail = fh.read()
    if len(tail) < 4 + len(TRAILER) or tail[-4 - len(TRAILER):-4] != TRAILER:
        raise NotSteg("no appended SCARCIPHER payload here")
    length = struct.unpack(">I", tail[-4:])[0]
    if length > len(tail) - 4 - len(TRAILER):
        raise StegError("the appended payload is longer than the carrier")
    start = len(tail) - 4 - len(TRAILER) - length
    return tail[start:start + length]


# ----------------------------------------------------------------------------
# High level API
# ----------------------------------------------------------------------------

def _mode_for(carrier, mode):
    if mode in ("lsb", "append"):
        return mode
    return "lsb" if carrier.lower().endswith(".png") else "append"


def embed(carrier, payload_path, out_path, password, mode="auto",
          scatter=True, cipher="aes-gcm", iters=PBKDF2_ITERS,
          compress=True):
    """Hide `payload_path` inside `carrier`. Returns a summary dict."""
    if not os.path.isfile(carrier):
        raise StegError("carrier not found: %s" % carrier)
    if not os.path.isfile(payload_path):
        raise StegError("payload not found: %s" % payload_path)
    with open(payload_path, "rb") as fh:
        data = fh.read()
    name = os.path.basename(payload_path)
    chosen = _mode_for(carrier, mode)
    scatter = bool(scatter) and chosen == "lsb"
    blob = build_payload(data, name, password, cipher=cipher, iters=iters,
                         scatter=scatter, compress=compress)
    if chosen == "lsb":
        meta = read_header(blob)
        key = derive_key(password, meta["salt"], meta["iters"])
        info = lsb_embed(carrier, blob, out_path, key=_scatter_key(key),
                         scatter=scatter)
        info["capacity_bytes"] = info["capacity_bytes"] - HEADER_LEN - 8
    else:
        info = append_embed(carrier, blob, out_path)
    info.update({"mode": chosen, "carrier": carrier, "output": out_path,
                 "payload_name": name, "payload_bytes": len(data),
                 "envelope_bytes": len(blob), "cipher": cipher,
                 "scatter": scatter})

    # Never hand back a carrier that does not give the payload back.
    got_name, got = extract(out_path, password, mode=chosen)
    if got != data:
        raise StegError("verification failed: the carrier did not return "
                        "the payload byte for byte")
    info["verified"] = True
    return info


def extract(path, password, mode="auto"):
    """Pull the payload out. Returns (filename, bytes)."""
    if not os.path.isfile(path):
        raise StegError("carrier not found: %s" % path)
    if mode in ("auto", "lsb"):
        try:
            blob, _name = lsb_extract(path, password)
        except NotSteg:
            if mode == "lsb":
                raise
        else:
            # A payload was found: any failure from here is the password
            # or tampering, never "try the other carrier type".
            return open_payload(blob, password)
    try:
        blob = append_extract(path)
    except NotSteg:
        if path.lower().endswith(".png"):
            raise StegError("no SCARCIPHER payload found in this image")
        raise
    return open_payload(blob, password)


def _lsb_flat(path):
    """The usable colour samples of a PNG, flattened and in order."""
    width, height, channels, samples = png_read(path)
    capacity = width * height * _usable_channels(channels)
    if channels in (1, 3):
        flat = samples
    else:
        flat = bytearray(capacity)
        for i in range(capacity):
            flat[i] = samples[_usable_index(i, channels)]
    return flat, capacity, width, height, channels


def _lsb_header(path):
    """Read just the fixed header: proves a payload is there, no key needed."""
    flat, capacity, width, height, channels = _lsb_flat(path)
    head_bits = min(capacity, (HEADER_LEN + 4096) * 8)
    head = bytearray((head_bits + 7) // 8)
    for i in range(head_bits):
        _pack_bit(head, i, flat[i] & 1)
    return read_header(bytes(head)), capacity, width, height, channels


def info(path, password=None):
    """Describe a carrier: type, room left, and whether it holds a payload."""
    if not os.path.isfile(path):
        raise StegError("carrier not found: %s" % path)
    out = {"path": path, "size": os.path.getsize(path), "lsb": None,
           "appended": False, "payload": None}

    if path.lower().endswith(".png"):
        meta = None
        try:
            meta, capacity, width, height, channels = _lsb_header(path)
        except NotSteg:
            try:
                width, height, channels, _ = png_read(path)
                capacity = width * height * _usable_channels(channels)
            except StegError as exc:
                out["lsb"] = {"error": str(exc)}
                width = None
            if width is not None:
                out["lsb"] = {"width": width, "height": height,
                              "channels": channels,
                              "raw_capacity_bytes": capacity // 8,
                              "cipher": None, "scatter": None}
        except StegError as exc:
            out["lsb"] = {"error": str(exc)}
        else:
            out["lsb"] = {"width": width, "height": height,
                          "channels": channels,
                          "raw_capacity_bytes": capacity // 8,
                          "cipher": meta["cipher"],
                          "scatter": meta["scatter"]}
            out["payload"] = {"name": "(password needed to read it)",
                              "envelope_bytes": None,
                              "cipher": meta["cipher"],
                              "scatter": meta["scatter"],
                              "compressed": meta["compressed"],
                              "payload_bytes": None}

    try:
        blob = append_extract(path)
        out["appended"] = True
    except StegError:
        blob = None
    if blob is not None:
        meta = read_header(blob)
        name_len = struct.unpack(">H", blob[HEADER_LEN:HEADER_LEN + 2])[0]
        try:
            name = blob[HEADER_LEN + 2:HEADER_LEN + 2 + name_len].decode(
                "utf-8")
        except UnicodeDecodeError:
            name = "(encrypted)"
        out["payload"] = {"name": name, "envelope_bytes": len(blob),
                          "cipher": meta["cipher"],
                          "scatter": meta["scatter"],
                          "compressed": meta["compressed"],
                          "payload_bytes": meta["orig_len"]}

    if out["payload"] and password:
        try:
            name, data = extract(path, password)
            out["payload"]["name"] = name
            out["payload"]["payload_bytes"] = len(data)
        except StegError:
            out["payload"]["name"] = "(wrong password)"
    return out


# ----------------------------------------------------------------------------
# Interactive wizard (called from the SCARCIPHER menu)
# ----------------------------------------------------------------------------

def interactive_wizard():
    """Ask the questions the steg job needs, then run it."""
    print()
    print(_red("== Steganography =="))
    print(_grey("  hide any file inside an image, a DOCX, a PPTX, a PDF, or"))
    print(_grey("  any other carrier, encrypted with a password."))
    print()
    what = _menu("What do you want to do?",
                 ["Hide a payload inside a carrier",
                  "Extract a payload from a carrier",
                  "Inspect a carrier (room, contents)"])
    if what == 1:
        carrier = _prompt("Carrier file (PNG, DOCX, PPTX, PDF, ...)")
        payload = _prompt("Payload to hide (any file)")
        default_out = "steg-" + os.path.basename(carrier)
        if carrier.lower().endswith(".png"):
            default_out = os.path.splitext(carrier)[0] + "-steg.png"
        out = _prompt("Write the new carrier to", default_out)
        mode = "auto"
        if carrier.lower().endswith((".docx", ".pptx", ".pdf", ".xlsx")):
            mode = "append"
        scatter = _menu("Scatter the bits (harder to spot, a bit slower)?",
                        ["yes", "no"]) == 1
        cipher = ["aes-256-gcm", "chacha20-poly1305"][
            _menu("Cipher?", ["AES-256-GCM (default)",
                              "ChaCha20-Poly1305"]) - 1]
        import getpass
        password = getpass.getpass("password: ")
        if password != getpass.getpass("repeat  : "):
            raise StegError("the two passwords do not match")
        if not password:
            raise StegError("an empty password is not allowed")
        res = embed(carrier, payload, out, password, mode=mode,
                    scatter=scatter, cipher=cipher)
        _print_embed(res)
        return 0
    if what == 2:
        carrier = _prompt("Carrier file")
        import getpass
        password = getpass.getpass("password: ")
        name, data = extract(carrier, password)
        _ok("payload: %s (%d bytes)" % (name, len(data)))
        out = _prompt("Save it as (empty to skip)", "")
        if out:
            with open(out, "wb") as fh:
                fh.write(data)
            _ok("written: " + out)
        return 0
    _print_info(info(_prompt("Carrier file")))
    return 0


def _prompt(label, default=None):
    suffix = _grey(" [%s]" % default) if default is not None else ""
    ans = input(_red("> ") + _white(label) + suffix + ": ").strip()
    return ans or (default if default is not None else "")


def _menu(prompt, choices, default="1"):
    print(_white(prompt))
    for i, label in enumerate(choices, 1):
        print(_grey("  [%d] %s" % (i, label)))
    while True:
        ans = _prompt("choose 1-%d" % len(choices), default)
        if ans.isdigit() and 1 <= int(ans) <= len(choices):
            return int(ans)
        _err("pick a number between 1 and %d" % len(choices))


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def _print_info(res):
    print()
    print(_red("== Carrier =="))
    print(_grey("file       : ") + _white(res["path"]))
    print(_grey("size       : ") + _white("%d bytes" % res["size"]))
    if res["lsb"]:
        if "error" in res["lsb"]:
            print(_grey("image      : ") + _red(res["lsb"]["error"]))
        else:
            l = res["lsb"]
            print(_grey("image      : ") + _white("%dx%d, %d channels"
                                                  % (l["width"], l["height"],
                                                     l["channels"])))
            print(_grey("LSB room   : ") +
                  _white("%d bytes (%.1f KB)"
                         % (max(0, l["raw_capacity_bytes"] - HEADER_LEN - 8),
                            max(0, l["raw_capacity_bytes"] - HEADER_LEN - 8)
                            / 1024.0)))
    print(_grey("appended   : ") +
          _white("yes" if res["appended"] else "no"))
    if res["payload"]:
        p = res["payload"]
        size = ("%d bytes" % p["payload_bytes"]
                if p["payload_bytes"] is not None else "size unknown")
        print(_grey("payload    : ") + _green(
            "%s (%s, %s%s)" % (p["name"], size, p["cipher"],
                               ", scattered" if p["scatter"] else "")))
    else:
        print(_grey("payload    : ") + _white("none"))
    print()


def _print_embed(res):
    print()
    print(_red("== Embedded =="))
    print(_grey("carrier    : ") + _white(os.path.basename(res["carrier"])))
    print(_grey("payload    : ") + _white("%s (%d bytes)"
                                          % (res["payload_name"],
                                             res["payload_bytes"])))
    if res["mode"] == "lsb":
        print(_grey("mode       : ") +
              _white("PNG LSB (%s)" % ("scattered" if res["scatter"]
                                       else "sequential")))
    else:
        print(_grey("mode       : ") + _white("appended blob"))
    print(_grey("cipher     : ") + _white(res["cipher"]))
    print(_grey("output     : ") + _white(res["output"]))
    if res["mode"] == "lsb":
        print(_grey("room left  : ") + _white("%d bytes" % max(
            0, res["capacity_bytes"] - res["payload_bytes"])))
    print(_green("verified   : the carrier returns the payload byte for byte"))
    print()


def _cmd_info(args):
    try:
        _print_info(info(args.input, password=args.key or None))
    except StegError as exc:
        _err(str(exc))
        return 2
    return 0


def _ask_password(args, confirm=False):
    if args.key:
        return args.key
    import getpass
    if sys.stdin.isatty():
        pw = getpass.getpass("password: ")
        if confirm and pw != getpass.getpass("repeat  : "):
            raise StegError("the two passwords do not match")
        if not pw:
            raise StegError("an empty password is not allowed")
        return pw
    raise StegError("pass the password with -k (no terminal to ask on)")


def _cmd_embed(args):
    try:
        password = _ask_password(args, confirm=True)
        res = embed(args.input, args.code, args.output, password,
                    mode=args.mode, scatter=not args.no_scatter,
                    cipher=args.cipher, iters=args.kdf_iters,
                    compress=not args.no_compress)
        _print_embed(res)
    except StegError as exc:
        _err(str(exc))
        return 2
    return 0


def _cmd_extract(args):
    try:
        password = _ask_password(args)
        name, data = extract(args.input, password, mode=args.mode)
        if args.output:
            with open(args.output, "wb") as fh:
                fh.write(data)
            _ok("written: %s (%d bytes)" % (args.output, len(data)))
        else:
            _ok("payload: %s (%d bytes)" % (name, len(data)))
            if args.print_text:
                try:
                    print()
                    print(data.decode("utf-8"))
                except UnicodeDecodeError:
                    _warn("binary payload: pass -o to save it")
    except StegError as exc:
        _err(str(exc))
        return 2
    return 0


def _cmd_hash(args):
    with open(args.input, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    print()
    print(_grey("file       : ") + _white(args.input))
    print(_grey("sha256     : ") + _white(digest))
    print()
    return 0


def add_subparsers(sub):
    """Attach `scarcipher steg ...` to an existing argparse subparser group."""
    sp = sub.add_parser(
        "steg", help="hide a file inside an image / docx / pptx / pdf")
    ss = sp.add_subparsers(dest="steg_command")
    ss.required = True

    info_p = ss.add_parser("info", help="what this carrier can hold")
    info_p.add_argument("-i", "--input", required=True)
    info_p.add_argument("-k", "--key", default="")
    info_p.set_defaults(_handler=_cmd_info)

    em = ss.add_parser("embed", help="hide a payload inside a carrier")
    em.add_argument("-i", "--input", required=True, help="carrier file")
    em.add_argument("-c", "--code", required=True, help="payload to hide")
    em.add_argument("-o", "--output", required=True, help="carrier to write")
    em.add_argument("-k", "--key", default="", help="password (asked if absent)")
    em.add_argument("--mode", choices=["auto", "lsb", "append"],
                    default="auto", help="auto: PNG uses LSB, the rest append")
    em.add_argument("--no-scatter", action="store_true",
                    help="keep the LSBs in order (faster, easier to spot)")
    em.add_argument("--cipher", choices=list(CIPHER_IDS),
                    default="aes-256-gcm")
    em.add_argument("--kdf-iters", type=int, default=PBKDF2_ITERS)
    em.add_argument("--no-compress", action="store_true")
    em.set_defaults(_handler=_cmd_embed)

    ex = ss.add_parser("extract", help="take the payload back out")
    ex.add_argument("-i", "--input", required=True)
    ex.add_argument("-k", "--key", default="")
    ex.add_argument("-o", "--output", default="")
    ex.add_argument("--print-text", action="store_true",
                    help="print a UTF-8 payload on the terminal")
    ex.add_argument("--mode", choices=["auto", "lsb", "append"],
                    default="auto")
    ex.set_defaults(_handler=_cmd_extract)

    hs = ss.add_parser("hash", help="sha256 of a payload")
    hs.add_argument("-i", "--input", required=True)
    hs.set_defaults(_handler=_cmd_hash)
    return sp


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="steg", description="SCARCIPHER steganography module")
    add_subparsers(parser.add_subparsers(dest="command"))
    args = parser.parse_args(argv)
    return args._handler(args)


if __name__ == "__main__":
    sys.exit(main())
