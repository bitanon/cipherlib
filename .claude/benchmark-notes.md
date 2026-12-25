# Benchmark: notes for cipherlib

Read with the shared `benchmark` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/benchmark/SKILL.md>,
or `../agent-skills/plugins/dart/skills/benchmark/SKILL.md`). These notes win
where the two disagree.

## Adding a benchmark

| Kind | Model | Shape |
|---|---|---|
| Stream cipher | `benchmark/chacha20.dart` | one size argument, three libraries |
| AEAD | `benchmark/chacha20_poly1305.dart` | one size argument, three libraries |
| AES mode | `benchmark/aes_cbc.dart` | size + key size arguments |
| Blowfish / Twofish mode | `benchmark/blowfish_cbc.dart`, `twofish_cbc.dart` | size + key size arguments |
| KEM | `benchmark/mlkem.dart` | one class per operation (keygen, encaps, decaps) |
| Key agreement | `benchmark/x25519.dart` | one class per operation (keygen, shared secret); `benchmark/ecdh.dart` the same, synchronous, keygen from a 56-byte seed |
| Signature | `benchmark/ecdsa.dart` | one class per operation (keygen, sign, verify); deterministic nonces, so `--verify` compares the signatures; verify decodes the public key in each run |
| Signature with an async peer | `benchmark/ed25519.dart` | as `ecdsa.dart`, every class an `AsyncBenchmark`; cipherlib signs with the 32-byte seed, so each run derives the public key, while `cryptography` signs with a key pair made in `setup()` that holds it, as each library's users keep their keys |
| RSA | `benchmark/rsa.dart` | one class per operation (sign, verify) and scheme, RSASSA-PSS and RSASSA-PKCS1-v1_5 with SHA-256, on a 64-byte message; the keys are three fixed PEM texts in `_rsa_keys.dart`, read once, as a server keeps its key, and PointyCastle's signers are made once too; RSASSA-PSS signs through the `$rsaPssSign` hook with one fixed 32-byte salt in both libraries, so `--verify` compares the signatures (`RSAPSS.sign` adds only the draw of the salt); RSAES-OAEP encrypts and decrypts a 32-byte key through `$rsaOaepEncrypt` with one fixed seed, which PointyCastle gets from a random source that returns it, so `--verify` compares the ciphertexts; RSA-KEM has cipherlib alone |
| Key wrap | `benchmark/aes_kw.dart` | one class per operation (wrap, unwrap) on a 32-byte key, KW and KWP per key size; each run makes the `AES` too |
| Format-preserving | `benchmark/aes_ff1.dart` | one class, encrypt or decrypt, per key size and input (6 and 16 digits, 256 numerals of radix 256); the `AESFF1` is made once, as a tokenizing service keeps its key |
| MAC | `benchmark/aes_cmac.dart` | size + key size arguments; the tag of the whole message, one direction; each run makes the `AES` too |
| Stream path | `benchmark/streams.dart` | a suite per cipher on the 0.10 converters: `one-shot` and `stream` rows, 1 MiB in 64 KiB chunks; a second table per AEAD: `one-shot`, `sealer` and `opener`, each returning the message, opened only under `--verify`; not in BENCHMARK.md |

- **Peers:** `pointycastle`, `cryptography` (async: every class in that
  file is an `AsyncBenchmark`), `pqcrypto`. XOR, XSalsa20 and its AEAD,
  PCBC, XTS, GCM-SIV, SIV, OCB, KW, KWP, FF1, X-Wing, MLKEM1024-P384,
  FrodoKEM and HPKE have only the cipherlib column,
  and so do AES-256 CMAC and EAX: pointycastle 4.0.0's `CMac.init`, on
  which its `EAX` runs, makes its zero IV as long as the key, so it refuses
  24- and 32-byte keys.
- **Classes:** `CipherlibBenchmark`, `CryptographyBenchmark`,
  `PointyCastleBenchmark`; KEMs `Cipherlib<Op>Benchmark`,
  `Pqcrypto<Op>Benchmark`. `super` names: `'cipherlib'`, `'cryptography'`,
  `'PointyCastle'`, `'pqcrypto'`.
- **Input:** fixed bytes, never random, the same in every class:
  `Uint8List.fromList(List.filled(size, 0x3f))` for the message, `0x9f` for
  the key, `0x2f` for a nonce, `0x87` for an IV. Standard nonce sizes: 12
  bytes for ChaCha20 and GCM, 24 for XChaCha20 and XSalsa20, 8 for Salsa20.
- **`run()`:** construct the cipher inside it
  (`ChaCha20(key).encrypt(input, nonce: nonce)`; an AEAD
  `ChaCha20Poly1305(key).encrypt(input, nonce: nonce)`).
- **Returned bytes:** a `Uint8List` (cryptography: `box.cipherText`); an
  AEAD returns ciphertext‖tag, as cipherlib's `encrypt` does (PointyCastle:
  its whole output; cryptography:
  `box.cipherText.followedBy(box.mac.bytes)`, which only `--verify`
  reads); a KEM returns `[ciphertext, sharedSecret]`; a key agreement the
  public key or the shared secret's bytes; a MAC its tag.
- **Two-direction modes** (CBC, ECB, GCM, CCM, ...) encrypt **and** decrypt
  half the payload (`List.filled(size >> 1, ...)`) and return the decrypted
  bytes, so one run processes `size` bytes and stays comparable with the
  stream ciphers.
- **Keyed families** make one suite per key size:
  `for (final keySize in [16, 24, 32]) 'AES-${keySize * 8} / CBC': (size) => [...]`.
  KEMs call `measureTable` with a column per operation and
  `metric: Metric.rate`.

### Same work in every library

Traps found in review:

- An AEAD's `encrypt` returns ciphertext and tag; the raw cipher's
  `convert` makes no tag.
- PointyCastle's `processBytes` buffers until `doFinal`: call it, or no tag
  is made and short inputs are never encrypted.
- `pc.BlockCipher(...).process` handles one block; loop `processBlock`.
- `pc.PaddedBlockCipher` pads stream modes (CTR, CFB, OFB) that cipherlib
  does not.
- Match counter widths.

### Registration

- `streamCiphers`: `"ChaCha20"`, `"ChaCha20 / Poly1305"`, ...
- `aesModes`: one suite per key size, `"AES-128 / <MODE>"`,
  `"AES-192 / <MODE>"`, `"AES-256 / <MODE>"`, in mode order, then
  `"AES-128 / CMAC"` and `"AES-256 / CMAC"`, then `"AES-128 / SIV"` and
  `"AES-256 / SIV"`, on keys of 32 and 64 bytes (two AES keys each), then
  `"AES-128 / EAX"` and `"AES-256 / EAX"`, and last `"AES-128 / OCB"` and
  `"AES-256 / OCB"`, with a 15-byte nonce.
- `blockCiphers`: `"<Cipher>-<bits> / <MODE>"` per key size.
- KEMs: `mlkem.kemSuites`, one entry per parameter set, then
  `xwing.kemSuites` and `mlkem1024p384.kemSuites`, then
  `frodokem.kemSuites`, `"FrodoKEM-640-AES"` to `"FrodoKEM-1344-SHAKE"`,
  joined into the same `'Key Encapsulation'` table. Encapsulation goes
  through the `$frodoEncaps` hook with fixed random bytes, as ML-KEM's
  does. The six eFrodoKEM sets (`frodokem.ephemeralSuites`) stay out of the
  table: each runs the matrix arithmetic of its FrodoKEM set and hashes a
  few bytes less, so its cells are the same within noise;
  `benchmark/frodokem.dart` alone measures all twelve.
- Key agreements: `x25519.agreementSuites`, `ecdh.agreementSuites` and
  `dh.agreementSuites`, joined into the `'Key Agreement'` table. DH is
  `"DH ffdhe2048"`, `"DH ffdhe3072"` and `"DH ffdhe4096"`, cipherlib alone:
  no other package here has it, and the RFC 3526 group of a size takes the
  time of the RFC 7919 one.
- HPKE: `hpke.hpkeSuites`, a suite per KEM with the KDF of its KEM and a
  cipher of its strength, `"HPKE X25519 / SHA-256 / ChaCha20Poly1305"`,
  `"HPKE P-256 / SHA-256 / AES-128-GCM"`, `"HPKE P-384 / SHA-384 /
  AES-256-GCM"` and `"HPKE P-521 / SHA-512 / AES-256-GCM"`, cipherlib
  alone (no other package here has HPKE), in a table of its own, `'HPKE'`,
  after `'Key Agreement'`: its columns are key generation from a seed and
  one message of 1 KiB sealed and opened, each with its context. Sealing
  goes through the `$hpkeSender` hook with a fixed seed of the ephemeral
  key. Another KDF or cipher moves a cell by microseconds, so the other
  44 suites stay out.
- Key agreement and ECDSA suites are one per curve: `"ECDH P-256"`,
  `"ECDH P-384"`, `"ECDH P-521"`, `"ECDH secp256k1"`,
  `"ECDH brainpoolP256r1"`, `"ECDH brainpoolP384r1"` and
  `"ECDH brainpoolP512r1"`, and the same for
  `"ECDSA"`, from the `curves` list of each file. `"ECDSA secp256k1"`
  runs with `lowS: true` against PointyCastle's `NormalizedECDSASigner`.
- Signatures: `ecdsa.signatureSuites`, then `schnorr.signatureSuites`,
  `"Schnorr secp256k1"`, cipherlib alone (no other package here has
  BIP 340), then
  `ed25519.signatureSuites`, `"Ed25519"`, with `cryptography` beside
  cipherlib, then `mldsa.signatureSuites`, `"ML-DSA-44"`, `"ML-DSA-65"` and `"ML-DSA-87"`,
  then `"HashML-DSA-44-with-SHA-256"`, `"HashML-DSA-65-with-SHA-384"` and
  `"HashML-DSA-87-with-SHA-512"`, the one hash `pqcrypto` has for each set,
  with `pqcrypto` beside cipherlib, in the `'Signatures'` table after
  `'Key Agreement'`. A HashML-DSA key pair is ML-DSA's, so its keygen
  column repeats theirs. Its sign column is not ML-DSA's plus a hash: the
  digest changes M', and with it the number of tries. Last come
  `slhdsa.signatureSuites`: `"SLH-DSA-SHA2-128s"`, `"SLH-DSA-SHA2-128f"`,
  `"SLH-DSA-SHAKE-128s"` and `"SLH-DSA-SHAKE-128f"`, with `pqcrypto`. The
  other eight sets run the same code on longer values and other tree
  shapes, and a signature of an `s` set takes a second or more, so they
  stay out of the table.
- LMS: `lms.lmsSuites`, `"LMS SHA-256"`, `"LMS SHA-256/192"`,
  `"LMS SHAKE256/256"` and `"LMS SHAKE256/192"`, cipherlib alone (no other
  Dart package has LMS), in a table of its own, `'LMS Verification'`, after
  `'Signatures'`: its columns are the Winternitz widths 1, 2, 4 and 8,
  which set the number of hashes, and each cell verifies one signature of a
  tree of height 10. The setup builds the key and the signature with
  hashlib's one-shot hashes and checks that it verifies. `lms.hssSuites`,
  the same through `HSS` with one level, reads 8 bytes more and stays out
  of the table; `benchmark/lms.dart` alone measures both.
- XMSS: `xmss.xmssSuites`, `"XMSS SHA-256"`, `"XMSS SHA-256/192"`,
  `"XMSS SHAKE256/256"` and `"XMSS SHAKE256/192"`, cipherlib alone (no
  other Dart package has XMSS), in a table of its own, `'XMSS
  Verification'`, after `'LMS Verification'`: its columns are four
  shapes, XMSS with a tree of height 10 and of 20, and XMSS^MT with 20/2
  and 60/12, the fewest and the most layers. Each cell verifies one
  signature. The setup builds a path without its tree with hashlib's
  one-shot hashes, since a tree of height 20 takes minutes, and checks
  that it verifies.
- RSA: `rsa.rsaSuites`, `"RSA-<bits> / PSS"` and `"RSA-<bits> /
  PKCS1-v1_5"` for 2048, 3072 and 4096 bits, with `pointycastle`, in a
  table of its own, `'RSA'`, after `'Signatures'`: its columns are sign and
  verify, with no key generation, which takes from a tenth of a second to
  seconds. Then `rsa.rsaEncryptionSuites`, `"RSA-<bits> / OAEP"` with
  `pointycastle` and `"RSA-<bits> / KEM"` alone, in the `'RSA Encryption'`
  table, whose columns are encrypt and decrypt: RSA-KEM encapsulates under
  the first and decapsulates under the second.
- Key wrap: `aes_kw.wrapSuites`, `"AES-<bits> / KW"` and `"AES-<bits> /
  KWP"` for 128 and 256 bits, in the `'Key Wrap'` table after `'AES'`.
- FF1: `aes_ff1.ff1Suites`, `"AES-<bits> / FF1 / <input>"` for 128 and
  256 bits, in the `'Format-Preserving Encryption'` table after
  `'Key Wrap'`.
- A package that does not support Dart 3.0 needs the CI step that removes
  it on 3.0 (see `pqcrypto` in `.github/workflows/test.yml`).

### Check

Benchmarks take minutes and load the machine: run them only when the
maintainer asks.

## Measuring a change

- **Files:** one `benchmark/<name>.dart` per cipher, mode, AEAD or KEM,
  over 1 MiB, 1 KiB and 32 B inputs. Run the matching
  KAT test first, then iterate with
  `dart run microbench benchmark/<name>.dart --quick`.
- **Signal:** beyond ±5% on 1 MiB inputs is signal; 32 B numbers are noisy.
- **Shared code:** a change to `lib/src/utils/` or a block-mode base class
  affects every mode on it; benchmark AES-CBC, AES-GCM and ChaCha20 at least.
- **Streams:** a change to a converter or `CipherSink` also runs
  `benchmark/streams.dart`; the stream row stays within 15% of one-shot.
- **Web-only code:** the 32-bit arithmetic of ML-KEM, ML-DSA, X25519,
  Ed25519 and the elliptic curves (`mlkem/arith_32bit.dart`,
  `mldsa/arith_32bit.dart`, `slhdsa/shake_32bit.dart`, `x25519/arith_32bit.dart`,
  `ed25519/arith_32bit.dart`, `ec/arith_32bit.dart`), and FrodoKEM's
  products (`frodokem/matrix_32bit.dart`), run only on the web;
  for a change there, measure on node. microbench fails there on Node 26
  for the key agreement and signature files ("type 'minified:...' is not a
  subtype of type 'bool'"), X25519's included: time such a change with a
  Stopwatch program compiled by `dart compile js -O4` until it is fixed.
- **Proof:** `dart test -p vm` (every KAT) and `dart test -p node`.
- **Bar:** AGENTS.md §5 "Performance".
- **Commit messages** for a regeneration: `Update benchmarks` or
  `Update BENCHMARK.md after <change>`.

## Regenerating BENCHMARK.md

`sh scripts/benchmark.sh` (`scripts\benchmark.bat` on Windows) writes it
from `benchmark/benchmark.dart` and saves the run to `build/benchmark.jsonl`;
then `dart run tool/sync_benchmark_readme.dart` re-embeds it in README
between `<!-- file: BENCHMARK.md -->` and `<!-- end BENCHMARK.md -->`.
Other embeds (`<!-- file: example/... -->`) are separate.

Use a fresh saved run after upgrading from microbench 0.9. The payload labels
now use IEC units (`1 MiB message`, `1 KiB message`), and comparisons match
columns by label.
