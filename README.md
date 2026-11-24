# SCARCIPHER

```
   _____ _________    ____  ______________  __  ____________
  / ___// ____/   |  / __ \/ ____/  _/ __ \/ / / / ____/ __ \
  \__ \/ /   / /| | / /_/ / /    / // /_/ / /_/ / __/ / /_/ /
 ___/ / /___/ ___ |/ _, _/ /____/ // ____/ __  / /___/ _, _/
/____/\____/_/  |_/_/ |_|\____/___/_/   /_/ /_/_____/_/ |_|
```

**Classical & modern encryption/decryption toolkit for learning and labs.**

Pure Python 3 standard library. No dependencies, no network. Caesar,
Playfair, Hill, DES, 3DES and AES are all implemented from scratch and
verified against the official FIPS/NIST test vectors.

> **Warning:** Caesar, Playfair and Hill are historical ciphers, DES is
> broken (56-bit key) and ECB mode leaks patterns. SCARCIPHER exists to
> *learn* how ciphers work. Protect real data with AES in CBC mode at
> minimum, and for production systems use a vetted AEAD library.

## Features

- **Six ciphers**: Caesar, Playfair, Hill, DES, 3DES (2-key and 3-key EDE) and AES (128/192/256)
- **Interactive wizard**: asks encrypt or decrypt, then the algorithm, then exactly the inputs that algorithm needs
- **Full flags mode**: everything scriptable, `--json` output, stdin and file input
- **DES / 3DES / AES from scratch**: AES S-boxes computed in GF(2^8), verified with FIPS-197 and SP 800-38A vectors (`scarcipher test`)
- **Block modes**: ECB and CBC, with random IV generation for CBC encryption
- **Padding**: PKCS#7, zeros, or none
- **Flexible encodings**: keys and data as text, hex or base64; text keys padded/truncated with a warning in the docs
- **Hill key validation**: checks the key matrix is invertible mod 26 before encrypting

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

1. **Encrypt or decrypt?**
2. **Which algorithm?** (Caesar / Playfair / Hill / DES / 3DES / AES)
3. **The inputs that algorithm needs** - e.g. the shift for Caesar, the
   keyword and I/J rule for Playfair, the key matrix for Hill (with an
   invertibility check), and for DES/3DES/AES the key, key format,
   block mode (ECB/CBC), IV, padding and input/output encoding.

Scripted examples:

```bash
scarcipher encrypt --algo caesar --shift 3 "HELLO"
scarcipher decrypt --algo caesar --shift 3 "KHOOR"

scarcipher encrypt --algo playfair --keyword MONARCHY "Hide the gold"
scarcipher decrypt --algo playfair --keyword MONARCHY --ij i "BFCKPDFIMPBZ"

scarcipher encrypt --algo hill --matrix "6,24,1;13,16,10;20,17,15" "ACT"
scarcipher decrypt --algo hill --matrix "6,24,1;13,16,10;20,17,15" "POH"

scarcipher encrypt --algo des --key 133457799bbcdff1 --mode ecb "top secret"
scarcipher encrypt --algo 3des --key-format text --key "my secret passphrase" \
    --mode cbc --out-format base64 "hello 3des"

scarcipher encrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \
    --mode cbc --out-format base64 "meet me at midnight"
scarcipher decrypt --algo aes --key 000102030405060708090a0b0c0d0e0f \
    --mode cbc --iv <iv-printed-by-encrypt> --in-format base64 "<blob>"

echo "piped input" | scarcipher encrypt --algo aes --key-format text \
    --key hunter2 --keybits 128

scarcipher list     # what each algorithm needs
scarcipher test     # known-answer tests vs official vectors
```

## Options

| Option | Meaning |
|---|---|
| `--algo` | caesar, playfair, hill, des, 3des or aes |
| `--shift` | Caesar shift, 1-25 |
| `--keyword` | Playfair keyword |
| `--ij` | Playfair I/J merge rule: `i` (J becomes I, default) or `j` |
| `--matrix` | Hill key matrix, e.g. `"6,24,1;13,16,10;20,17,15"` (checked invertible mod 26) |
| `--key`, `--key-format` | Key as hex (exact length), text (padded/truncated) or base64 |
| `--keybits` | AES key size for text keys: 128, 192 or 256 |
| `--mode` | `ecb` or `cbc` (default cbc) |
| `--iv` | IV in hex for CBC; a random IV is generated when omitted on encrypt |
| `--padding` | `pkcs7` (default), `zeros` or `none` |
| `--in-format` / `--out-format` | text, hex or base64 |
| `-f, --file` / `-o, --output` | Read input from / write result to a file |
| `--json` | Machine-readable output |
| `--no-color` | Disable colored output |
| `-v, --version` | Version |

## Tests

```bash
python3 -m unittest discover -s tests -v
scarcipher test
```

Covers Caesar, Playfair and Hill round trips plus the official DES
(FIPS 46-3), 3DES and AES (FIPS-197, SP 800-38A CBC) known-answer
vectors.

## Sample data

`samples/plaintext.txt` - a short message to play with:

```bash
scarcipher encrypt --algo aes --key-format text --key "kali linux" -f samples/plaintext.txt
```

## Ethics

SCARCIPHER is a learning utility for cryptography courses, CTFs and
authorized lab work. Only encrypt or decrypt data you own or are
allowed to handle.

## Author

Made by **Zenoth** â [LinkedIn](https://www.linkedin.com/in/omar-abdulaziz-a092b8373)
