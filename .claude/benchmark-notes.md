# Benchmark: notes for cipherlib

Read with the shared `benchmark` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/benchmark/SKILL.md>,
or `../agent-skills/plugins/dart/skills/benchmark/SKILL.md`). These notes win
where the two disagree. Benchmarks take minutes and load the machine: run
them only when the maintainer asks.

## Adding a benchmark

Copy the file of the same kind; `benchmark/benchmark.dart` shows the suite
names and the order of the tables.

| Kind | Model | Shape |
|---|---|---|
| Stream cipher, AEAD | `chacha20.dart`, `chacha20_poly1305.dart` | one size argument |
| AES, Blowfish, Twofish mode | `aes_cbc.dart`, `blowfish_cbc.dart` | size and key size; a suite per key size, `"AES-128 / CBC"` |
| MAC, key wrap, FF1 | `aes_cmac.dart`, `aes_kw.dart`, `aes_ff1.dart` | each run makes the `AES` too, but FF1 keeps its object, as a tokenizing service does |
| KEM | `mlkem.dart` | a class per operation; `measureTable`, `Metric.rate` |
| Key agreement | `x25519.dart`, `ecdh.dart` | a class per operation; a suite per curve from `curves` |
| Signature | `ecdsa.dart`; `ed25519.dart` with an async peer | a class per operation; deterministic nonces, so `--verify` compares signatures; verify decodes the public key in each run |
| RSA | `rsa.dart` | sign, verify, encrypt and decrypt per scheme; fixed PEM keys in `_rsa_keys.dart`, read once |
| Verify only | `lms.dart`, `xmss.dart` | the setup builds a key and a signature with hashlib's one-shot hashes and checks that it verifies |
| Stream path | `streams.dart` | `one-shot`, `stream`, `sealer` and `opener` rows, 1 MiB in 64 KiB chunks; not in BENCHMARK.md |

- **Peers:** `pointycastle`, `cryptography` (async: every class in such a
  file is an `AsyncBenchmark`) and `pqcrypto`. Many suites have cipherlib
  alone, where no package here has the algorithm. pointycastle 4.0.0's
  `CMac.init` refuses 24- and 32-byte keys, so AES-256 CMAC and EAX have
  cipherlib alone. A package that does not support Dart 3.0 needs the CI
  step that removes it there (see `pqcrypto` in
  `.github/workflows/test.yml`).
- **Classes:** `CipherlibBenchmark`, `CryptographyBenchmark`,
  `PointyCastleBenchmark`, or `Cipherlib<Op>Benchmark` per operation.
  `super` names: `'cipherlib'`, `'cryptography'`, `'PointyCastle'`,
  `'pqcrypto'`.
- **Input:** fixed bytes, never random, the same in every class:
  `List.filled(size, 0x3f)` for the message, `0x9f` for the key, `0x2f`
  for a nonce, `0x87` for an IV, each in a `Uint8List`. Nonces: 12 bytes
  for ChaCha20 and GCM, 24 for XChaCha20 and XSalsa20, 8 for Salsa20.
- **`run()`** constructs the cipher inside it and returns a `Uint8List`:
  an AEAD ciphertext‖tag (cryptography:
  `box.cipherText.followedBy(box.mac.bytes)`), a KEM
  `[ciphertext, sharedSecret]`, a key agreement the public key or the
  secret, a MAC its tag.
- **Two-direction modes** encrypt **and** decrypt half the payload
  (`size >> 1`) and return the decrypted bytes, so one run processes
  `size` bytes like the stream ciphers.
- **A random step goes through a hook with fixed bytes,** so `--verify`
  compares outputs: `$frodoEncaps` and ML-KEM's, `$hpkeSender`,
  `$rsaPssSign` (one salt in both libraries), `$rsaOaepEncrypt` (the seed
  that PointyCastle gets from a random source returning it).
- **Each library's users keep their keys their way:** cipherlib signs
  Ed25519 with the 32-byte seed, deriving the public key in each run;
  `cryptography` signs with a key pair made in `setup()`.

### Same work in every library

- An AEAD's `encrypt` returns ciphertext and tag; the raw cipher's
  `convert` makes no tag.
- PointyCastle's `processBytes` buffers until `doFinal`: call it, or no
  tag is made and short inputs are never encrypted.
  `pc.BlockCipher(...).process` handles one block: loop `processBlock`.
  `pc.PaddedBlockCipher` pads stream modes that cipherlib does not.
- Match counter widths. `"ECDSA secp256k1"` runs with `lowS: true`
  against PointyCastle's `NormalizedECDSASigner`.

### What stays out of the tables, and why

- **eFrodoKEM** (`frodokem.ephemeralSuites`), **HSS** (`lms.hssSuites`),
  the RFC 3526 DH groups and DH above 4096 bits: each takes the time of a
  set that is in. `benchmark/frodokem.dart` and `lms.dart` alone measure
  them.
- **HPKE:** one suite per KEM; another KDF or cipher moves a cell by
  microseconds.
- **SLH-DSA:** the four 128-bit sets; the other eight run the same code,
  and an `s` signature takes a second or more.
- **RSA key generation,** which takes from a tenth of a second to
  seconds.
- **ECVRF:** a try-and-increment suite takes the time of its input. The
  benchmark's first hash is a point on both curves, so its cells show the
  best case; the average takes one hash and one square root more.
- A HashML-DSA sign cell is not ML-DSA's plus a hash: the digest changes
  M', and with it the number of tries.

## Measuring a change

- **Files:** one `benchmark/<name>.dart` per algorithm, over 1 MiB, 1 KiB
  and 32 B. Run the matching KAT test first.
- **Signal:** beyond ±5% on 1 MiB inputs; 32 B numbers are noisy.
- **Shared code:** a change to `lib/src/utils/` or a block-mode base class
  reaches every mode: benchmark AES-CBC, AES-GCM and ChaCha20 at least. A
  change to a converter or `CipherSink` also runs `streams.dart`; the
  stream row stays within 15% of one-shot.
- **Web-only code** (the `*_32bit.dart` twins) is measured on node.
  microbench fails there on Node 26 for the key agreement and signature
  files ("type 'minified:...' is not a subtype of type 'bool'"): time
  such a change with a Stopwatch program compiled by
  `dart compile js -O4`.
- **Proof:** `dart test -p vm` and `dart test -p node`. Bar: AGENTS.md §5
  "Performance".
- **Commit messages** for a regeneration: `Update benchmarks` or
  `Update BENCHMARK.md after <change>`.

## Regenerating BENCHMARK.md

`sh scripts/benchmark.sh` (`scripts\benchmark.bat` on Windows) writes it
from `benchmark/benchmark.dart` and saves the run to
`build/benchmark.jsonl`; then `dart run tool/sync_benchmark_readme.dart`
re-embeds it in the README between `<!-- file: BENCHMARK.md -->` and
`<!-- end BENCHMARK.md -->`. For some tables only: compile
`benchmark/benchmark.dart` to `build/benchmark.exe` and run it with
`--full --progress=off --filter="<Table> /" --update=build/benchmark.jsonl
--format=html --out=BENCHMARK.md`, then re-embed.
