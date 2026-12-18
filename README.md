# SCARCIPHER

```
   _____ _________    ____  ______________  __  ____________
  / ___// ____/   |  / __ \/ ____/  _/ __ \/ / / / ____/ __ \
  \__ \/ /   / /| | / /_/ / /    / // /_/ / /_/ / __/ / /_/ /
 ___/ / /___/ ___ |/ _, _/ /____/ // ____/ __  / /___/ _, _/
/____/\____/_/  |_/_/ |_|\____/___/_/   /_/ /_/_____/_/ |_|
```

**Classical & modern cryptography toolkit for learning and labs.**

Pure Python 3 standard library. No dependencies, no network. Caesar,
Playfair, Hill, DES, 3DES, AES, RSA and every hash here are implemented
from scratch and verified against the official FIPS / NIST / RFC vectors.

> **Warning:** Caesar, Playfair and Hill are historical ciphers, DES is
> broken (56-bit key) and ECB mode leaks patterns, and a fast hash is the
> wrong tool for a password. SCARCIPHER
> exists to *learn* how this all works. Protect real data with AES in CBC
> mode at minimum, and for production systems use a vetted AEAD library.

## Features

- **Seven ciphers**: Caesar, Playfair, Hill, DES, 3DES (2-key and 3-key EDE), AES (128/192/256) and RSA
- **Five hashes**: SHA-256, SHA-512, SHA3-256, BLAKE2b and HMAC-SHA256
- **RSA the whole way**: key generation, PKCS#1 v1.5 and OAEP-SHA256 encryption, and PKCS#1 v1.5 signatures over SHA-256
- **Hash audit**: after any hash, the tool explains how that hash leaks, how it is cracked and looked up in rainbow tables, and the fix. `scarcipher audit <digest>` proves it with a local rainbow-table lookup
- **Interactive wizard**: asks what you want to do (encrypt, decrypt, hash), then the algorithm, then exactly the inputs that job needs
- **Full flags mode**: everything scriptable, `--json` output, stdin and file input
- **From scratch**: AES S-boxes computed in GF(2^8), SHA constants derived from the square and cube roots of the primes, Keccak-f[1600], BLAKE2b, Miller-Rabin primes and CRT RSA. All checked against the official vectors (`scarcipher test`)
- **Block modes**: ECB and CBC, with random IV generation for CBC encryption
- **Padding**: PKCS#7, zeros, or none
- **Flexible encodings**: keys and data as text, hex or base64
- **Hill key validation**: checks the key matrix is invertible mod 26 before encrypting
- **Step-by-step explanation**: `--explain` draws what the algorithm actually did as boxes joined by arrows, `--explain-code` prints the code behind each stage, and `--html report.html` writes the same run as one page that opens in a browser
- **Steganography**: hide any file inside a PNG (LSB, sequential or scattered), a DOCX / PPTX / XLSX, a PDF, a JPEG or any other carrier, encrypted with AES-256-GCM or ChaCha20-Poly1305

## Install on Kali Linux

```bash
git clone https://github.com/omar-alhelaly/SCARCIPHER.git
cd SCARCIPHER
chmod +x install.sh
./install.sh
```

Per-user install without sudo:

```bash
./install.sh --user
```

## Usage

Interactive (default, no arguments):

```bash
scarcipher
```

The wizard asks:

1. **Encrypt, decrypt or hash?**
2. **Which algorithm?** (Caesar / Playfair / Hill / DES / 3DES / AES / RSA,
   or one of the five hashes)
3. **The inputs that algorithm needs** - the shift for Caesar, the keyword
   and I/J rule for Playfair, the key matrix for Hill (checked for you),
   the key and mode for DES/3DES/AES, the key file and padding for RSA, or
   the salt and pepper for a hash.
4. **After the result**, whether to show the step-by-step explanation, the
   code behind each step, the rainbow-table audit (for a hash) and an HTML
   report.

Scripted examples:

```bash
scarcipher encrypt --algo caesar --shift 3 "HELLO"
scarcipher decrypt --algo playfair --keyword MONARCHY "GATLMZCLRQXA"
scarcipher encrypt --algo hill --matrix "6,24,1;13,16,10;20,17,15" "ACT"

scarcipher encrypt --algo des --key 133457799bbcdff1 --mode ecb "top secret"
scarcipher encrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \
    --mode cbc --out-format base64 "meet me at midnight"
scarcipher decrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \
    --mode cbc --iv <iv-printed-by-encrypt> --in-format base64 "<blob>"

scarcipher rsa-keygen --bits 2048 -o key.json
scarcipher encrypt --algo rsa --key-file key.json --out-format base64 \
    "meet me at midnight"
scarcipher decrypt --algo rsa --key-file key.json --in-format base64 "<ct>"
scarcipher sign   --key-file key.json "release v1.2.0"
scarcipher verify --key-file key.json --sig <signature> "release v1.2.0"

scarcipher hash --algo sha256 "hello"
scarcipher hash --algo sha256 --random-salt --explain "hunter2"
scarcipher hash --algo sha256 --audit "hunter2"
scarcipher audit 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8

scarcipher steg embed -i photo.png -c payload.py -o photo-steg.png -k 'S3cr3t!'
scarcipher steg extract -i photo-steg.png -k 'S3cr3t!' -o recovered.py

scarcipher list     # what each algorithm needs
scarcipher test     # known-answer tests vs official vectors
```

## RSA

```bash
scarcipher rsa-keygen --bits 2048 -o key.json     # mode 600, prints the public half
scarcipher encrypt --algo rsa --key-file key.json --out-format base64 "secret"
scarcipher decrypt --algo rsa --key-file key.json --in-format base64 "<ct>"
```

- A **private** key file holds both halves, so it can encrypt, decrypt and sign. Share only the public half (`rsa-keygen` prints it, and it is the same file with the private fields removed).
- `--rsa-padding pkcs1` is PKCS#1 v1.5 (the default), `oaep` is OAEP with SHA-256 (needs a 1024-bit key or bigger), and `raw` is textbook RSA: deterministic and malleable, for demonstration only.
- Decryption uses the CRT (two half-size exponentiations) and the trace shows both.
- Interoperates with OpenSSL in both directions: an OpenSSL `pkeyutl` ciphertext decrypts here, ours decrypts there, and our signatures pass `openssl dgst -verify`.

## Steganography

Hide any file - a script, a document, a binary - inside a carrier, and get
it back **byte for byte** with the password. The payload is compressed,
encrypted with an AEAD, and the carrier is verified before you get it.

```bash
scarcipher steg info    -i photo.png
scarcipher steg embed   -i photo.png -c payload.py -o photo-steg.png -k 'S3cr3t!'
scarcipher steg extract -i photo-steg.png -k 'S3cr3t!' -o recovered.py
scarcipher steg hash    -i payload.py
```

### Carriers

| Carrier | Technique | The file still opens? |
|---|---|---|
| **PNG** | one bit per colour sample (alpha untouched), sequential or scattered with a keyed permutation | yes, the picture is pixel-identical apart from the LSBs |
| **DOCX / PPTX / XLSX** | encrypted blob appended behind the ZIP end-of-central-directory | yes, Word / PowerPoint / Excel open it normally |
| **PDF** | encrypted blob appended after `%%EOF` | yes, every PDF reader ignores trailing bytes |
| **JPEG** | appended after the `FFD9` end-of-image marker | yes, the photo renders normally |
| **anything else** | appended at the end of the file | yes, the original application reads the file as usual |

PNG gets true LSB steganography because it is lossless. JPEG is lossy, so
an LSB payload would be destroyed by the first re-encode: it takes the
appended form instead, which is exactly what makes it survive.

### How it works

```
payload --zlib--> [ AES-256-GCM | ChaCha20-Poly1305 ] --> envelope --> carrier
                        ^
        PBKDF2-HMAC-SHA256 (210000 rounds, 16-byte random salt)
```

- **Key**: `PBKDF2-HMAC-SHA256(password, salt, 210000)` → 256-bit key. A
  fresh 16-byte salt and 12-byte nonce per payload, both stored in the
  clear header.
- **AEAD**: AES-256-GCM by default, ChaCha20-Poly1305 with
  `--cipher chacha20-poly1305`. Any flipped bit in the payload or in the
  header is caught: the tag simply does not verify, and the tool says so
  instead of handing you corrupt bytes.
- **Scatter**: with `--scatter` (the default for PNG) the payload bits are
  written through a keyed four-round Feistel permutation of the body
  region, so they are spread over the whole picture instead of sitting in
  the first rows. The header stays sequential; the body never lands on it.
- **Compression**: `zlib` level 9, kept only when it actually shrinks the
  payload. `--no-compress` turns it off.
- **Verified**: `embed` extracts what it just wrote and compares it before
  telling you it worked. A carrier that does not give the payload back is
  an error, never a "done".

### Options

| Option | Meaning |
|---|---|
| `-i, --input` | Carrier file (PNG, DOCX, PPTX, XLSX, PDF, JPEG, ...) |
| `-c, --code` | Payload to hide |
| `-o, --output` | Carrier to write |
| `-k, --key` | Password (asked for if omitted) |
| `--mode` | `auto` (default: PNG uses LSB, the rest append), `lsb`, `append` |
| `--no-scatter` | Keep the LSBs in order: faster, but easier to spot |
| `--cipher` | `aes-256-gcm` (default) or `chacha20-poly1305` |
| `--kdf-iters` | PBKDF2 rounds, default 210000 |
| `--no-compress` | Store the payload uncompressed |

### Limits worth knowing

- **PNG must be 8-bit and non-interlaced.** Anything else is rejected with
  the fix: `convert in.png -depth 8 -interlace none out.png`. Palette PNGs
  are expanded to RGBA on the way through.
- **Room**: a PNG holds `width * height * 3` bits (RGBA) or
  `width * height` bits (greyscale), minus the 47-byte header. A 1080p
  picture is a little under 750 KB.
- **Scattering costs size**: randomising the LSBs makes the PNG much less
  compressible, so a scattered 1080p carrier can be several MB. Drop
  `--scatter` when you care about the file size.
- **No password recovery.** The key comes from the password, and nothing
  else is stored. Lose it and the payload is gone, by design.
- **Re-encoding kills an LSB payload.** Opening a stego PNG in an editor
  and saving it again (or converting it to JPEG) destroys the bits. The
  appended carriers survive re-copying, not re-saving.

## Hashing, and what a hash does not protect you from

```bash
scarcipher hash --algo sha256 --explain "hello"
scarcipher hash --algo sha256 --salt demo --pepper app-secret --audit "hunter2"
scarcipher audit 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

Every hash run ends with the same four answers:

1. **How the hash gets out of the database**: SQL injection, a leaked backup, an exposed replica, logs and `.env` files, malware or an insider, and then combolists that circulate for years.
2. **How it is turned back into the password**: rainbow tables, online lookup services (crackstation, hashes.com), wordlists with rules (rockyou, SecLists), GPU tools (hashcat, john), and for NTLM the pass-the-hash shortcut.
3. **How long a full keyspace takes** on one GPU for that algorithm, computed from its real hashcat speed.
4. **The fix**, in the order that matters: a unique **salt** per user (kills rainbow tables), a **pepper** kept outside the database (a dump alone is not enough), and a **slow KDF** - bcrypt cost 12+, scrypt N=2^15, or Argon2id 64 MiB - which is the only thing that makes guessing expensive. Plus constant-time comparison, rate limiting, MFA, a breached-password check, and migrating old rows on login.

`scarcipher audit <digest>` does not just talk: it identifies the algorithm by the digest length, builds a small rainbow table in memory, and looks the digest up in it. That is why `--salt` matters.

## Explain every step

Add `--explain` to any run and the tool draws what the algorithm did,
stage by stage: one box per stage with the value going in and coming out,
joined by arrows. The trace is recorded while the real run happens, so the
values are the ones that were actually used, not a written-up example.

```bash
scarcipher encrypt --algo caesar --shift 3 --explain "HELLO"
```

```
== How it worked, step by step ==
algorithm : CAESAR   operation : encrypt

┌─ 1. Read the input text ─────────────────────────────────────────────┐
│ in  : text                                                           │
│       the classical ciphers work on letters only                     │
│ out : "HELLO"  (5 chars)                                             │
└──────────────────────────────────────────────────────────────────────┘
                                   ▼
┌─ 2. Check the shift ─────────────────────────────────────────────────┐
│ in  : shift = 3                                                      │
│       the shift has to be a whole number from 1 to 25                │
│       shift = 3, so the run continues                                │
│ out : valid                                                          │
└──────────────────────────────────────────────────────────────────────┘
                                   ▼
┌─ 3. Walk every character and shift the letters ──────────────────────┐
│ in  : "HELLO"  (5 chars)                                             │
│       A-Z and a-z move +3 places around the alphabet (mod 26);       │
│       anything else is copied                                        │
│       H  7 +3 = 10 -> K                                              │
│       E  4 +3 = 7 -> H                                               │
│       L  11 +3 = 14 -> O                                             │
│       O  14 +3 = 17 -> R                                             │
│ out : "KHOOR"  (5 chars)                                             │
└──────────────────────────────────────────────────────────────────────┘
```

`--explain-code` prints the code behind each stage as well, taken from the
function that does the work (`caesar()`, `_des_block()`,
`aes_encrypt_block()`, `_modexp()`, `sha256()`, ...).

What each algorithm shows:

| Algorithm | Stages in the trace |
|---|---|
| Caesar | shift check, direction for decryption, the first letters mapped one by one |
| Playfair | the 5x5 square, the digraphs, the rule (row / column / rectangle) for each digraph |
| Hill | matrix check and determinant, inverse matrix for decryption, letters to numbers, padding, the matrix multiplication per block |
| DES | key schedule and K1/K2/K16, IP, the first Feistel round in full (expansion, XOR, S-boxes, P), rounds 2-16, IP^-1 |
| 3DES | the three passes (E with K1, D with K2, E with K3) and their intermediate values |
| AES | key expansion, AddRoundKey 0, round 1 step by step, rounds 2..Nr-1, the final round |
| ECB / CBC | every block, and for CBC the XOR with the IV or with the previous ciphertext block |
| RSA | the key, the padding block, the square-and-multiply count, and on decrypt the CRT halves |
| Hashes | read, pad (Merkle-Damgard or pad10*1), split into blocks, the compression function with round 1's numbers, the final digest |
| HMAC | key preparation, the inner hash, the outer hash |

Only the first block is traced inside, so a long message stays readable.

## HTML report

```bash
scarcipher hash --algo sha256 --explain-code --html report.html "hello"
```

One self-contained page: the result, the whole diagram as cards joined by
arrows, the code behind each step, and for a hash the whole security
advice. No assets, no JavaScript, no network - open it with `file://`.

## Options

| Option | Meaning |
|---|---|
| `--algo` | caesar, playfair, hill, des, 3des, aes, rsa (or a hash name for `hash`) |
| `--shift` | Caesar shift, 1-25 |
| `--keyword`, `--ij` | Playfair keyword and I/J merge rule |
| `--matrix` | Hill key matrix, e.g. `"6,24,1;13,16,10;20,17,15"` |
| `--key`, `--key-format`, `--keybits` | Symmetric key as hex (exact length), text or base64 |
| `--key-file` | RSA key file written by `rsa-keygen` |
| `--rsa-padding` | `pkcs1` (default), `oaep`, `raw` |
| `--mode`, `--iv`, `--padding` | Block mode, IV, padding scheme |
| `--salt`, `--random-salt`, `--pepper`, `--hmac-key` | Hash salting, peppering and HMAC keys |
| `--audit` | After hashing, attack the digest with a local rainbow table |
| `--sig` | Signature to verify (signatures are PKCS#1 v1.5 over SHA-256) |
| `--in-format` / `--out-format` | text, hex or base64 |
| `-f, --file` / `-o, --output` | Read input from / write result to a file |
| `--explain` | After the result, show what the run did stage by stage |
| `--explain-code` | With `--explain`, also print the code behind each stage |
| `--html PATH` | Write the whole run as a page that opens in a browser |
| `--json` | Machine-readable output (includes the trace and the diagram) |
| `--no-color` | Disable colored output |
| `--mode`, `--cipher`, `--kdf-iters`, `--no-scatter` | `steg` carrier mode, AEAD, PBKDF2 rounds and LSB scattering |
| `-v, --version` | Version |

## Tests

```bash
python3 -m unittest discover -s tests -v
scarcipher test
```

- `tests/test_scarcipher.py`, `tests/test_scarcipher_round2.py` - classical round trips and the official DES (FIPS 46-3), 3DES and AES (FIPS-197, SP 800-38A) vectors
- `tests/test_explain.py` - the step trace: every algorithm records one, the values chain into the real result, the diagram stays a rectangle
- `tests/test_hash.py` - every hash against `hashlib` and `hmac` at the padding boundaries, the trace, the audit and the HTML escaping
- `tests/test_rsa.py` - key generation, PKCS#1 v1.5 / OAEP / raw round trips, signatures, corrupt keys, and the CLI
- `tests/test_steg.py` - RFC 8439 ChaCha20-Poly1305 and FIPS 197 / NIST GCM vectors, the keyed permutation as a bijection and its inverse, the envelope and its tamper detection, every PNG layout (grey / grey+alpha / RGB / RGBA) round-tripped both scattered and sequential with both ciphers, the appended carriers (DOCX / PDF / JPEG) still opening normally

## Sample data

`samples/plaintext.txt` - a short message to play with:

```bash
scarcipher encrypt --algo aes --key-format text --key "kali linux" -f samples/plaintext.txt
```

## Ethics

SCARCIPHER is a learning utility for cryptography courses, CTFs and
authorized lab work. Only encrypt, decrypt, hash or sign data you own or
are allowed to handle. The audit command is for your own hashes and for
training ranges.

## Author

Made by **Zenoth** - [LinkedIn](https://www.linkedin.com/in/omar-abdulaziz-a092b8373)
