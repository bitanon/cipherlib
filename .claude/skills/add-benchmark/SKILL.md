---
name: add-benchmark
description: Add a cipherlib benchmark: benchmark/<name>.dart and its group in benchmark/benchmark.dart. Use for a new cipher, mode, AEAD or KEM, a competing package, or "add benchmarks". For before/after numbers use benchmark.
argument-hint: "<algorithm> [competing package]"
---

# Add a benchmark: one file, one registration

A benchmark is done when it runs on its own **and** appears in the suite that
generates BENCHMARK.md. The harness is
[microbench](https://bitanon.dev/microbench/) (a dev dependency); copy the
closest existing file:

| Kind | Model | Shape |
|---|---|---|
| Stream cipher | `benchmark/chacha20.dart` | one size argument, three libraries |
| AEAD | `benchmark/chacha20_poly1305.dart` | one size argument, three libraries |
| AES mode | `benchmark/aes_cbc.dart` | size + key size arguments |
| Blowfish / Twofish mode | `benchmark/blowfish_cbc.dart`, `twofish_cbc.dart` | size + key size arguments |
| KEM | `benchmark/mlkem.dart` | one class per operation (keygen, encaps, decaps) |

Use `AsyncBenchmark` when any compared library's API is async (the
`cryptography` package is), and keep every class in the file on the same base
so all libraries pay the same `await` overhead. Otherwise `SyncBenchmark`.

## 1. `benchmark/<name>.dart`

**A comparison is not mandatory.** Compare against `pointycastle`,
`cryptography` or `pqcrypto` when they implement the algorithm. When nothing
comparable exists, a cipherlib-only benchmark is fine (XOR, the Salsa20
family, PCBC and XTS have only the cipherlib column). Never add a dependency
just to have a peer; a new dev dependency needs the maintainer's approval
first (AGENTS.md).

- Header: the `// Copyright (c) <year>, Sudipto Chandra` lines.
- Imports: `package:cipherlib/cipherlib.dart`, each compared package with a
  short prefix (`as pc`, `as crypto`, `as pqc`),
  `package:microbench/microbench.dart` (`SyncBenchmark`, `AsyncBenchmark`,
  `runMain`, `Metric`), then `'_common.dart'` (the message sizes and the
  table helpers `measureSizes` and `measureTable`).
- One class per library, named `CipherlibBenchmark`,
  `CryptographyBenchmark`, `PointyCastleBenchmark` (KEMs:
  `Cipherlib<Op>Benchmark`, `Pqcrypto<Op>Benchmark`). The name passed to
  `super` is the library as the table shows it: `'cipherlib'`,
  `'cryptography'`, `'PointyCastle'`, `'pqcrypto'`.
- Inputs are fixed bytes built in the constructor, the same in every class:
  `Uint8List.fromList(List.filled(size, 0x3f))` for the message, `0x9f` for
  the key, `0x2f` for a nonce, `0x87` for an IV. Never random: every library
  must process identical bytes. Use the standard nonce sizes (12 bytes for
  ChaCha20 and GCM, 24 for XChaCha20 and XSalsa20, 8 for Salsa20).
- `run()` does the whole operation a user would call. Construct the cipher
  inside `run()` (`ChaCha20(key, nonce).convert(input)`) so key setup is
  measured for every library alike. `setup()` and `teardown()` run outside
  the timing.
- **`run()` returns comparable bytes**, so `--verify` can check that the
  rows of a group did the same work: a `Uint8List` (cryptography:
  `box.cipherText`), an AEAD `[ciphertext, tag]` (cipherlib
  `[result.data, result.mac.bytes]`; PointyCastle splits its output with
  `Uint8List.sublistView`), a KEM `[ciphertext, sharedSecret]`. When a
  default differs only in where the keystream starts (cipherlib's ChaCha20
  counter is 1, the others' 0), pass the other value explicitly; it costs
  the same.
- **Two-direction modes** (CBC, ECB, GCM, CCM, ...) encrypt **and** decrypt
  half the payload (`List.filled(size >> 1, ...)`) and return the
  decrypted bytes, so one run processes `size` bytes and the throughput stays
  comparable with the stream ciphers.
- **Do the same work in every library.** Traps found in review: an AEAD's
  `convert` is the bare cipher (call `sign`); PointyCastle's
  `processBytes` buffers until `doFinal` (call it, or no tag is made and
  short inputs are never encrypted); `pc.BlockCipher(...).process` handles
  one block (loop `processBlock`); `pc.PaddedBlockCipher` pads stream modes
  (CTR, CFB, OFB) that cipherlib does not; match counter widths.
- `main` measures one table with `measureSizes`, the group named as in the
  README, **cipherlib first** (the baseline of the ratios), and the same rows
  in the same order as its group in `benchmark.dart`:
  ```dart
  void main(List<String> args) => runMain(args, () async {
        await measureSizes('ChaCha20', {
          'ChaCha20': (size) => [
                CipherlibBenchmark(size),
                CryptographyBenchmark(size),
                PointyCastleBenchmark(size),
              ],
        });
      });
  ```
  Keyed families make one group per key size:
  `for (final keySize in [16, 24, 32]) 'AES-${keySize * 8} / CBC': (size) => [...]`.
  KEMs call `measureTable` with a column per operation and
  `metric: Metric.rate`.

## 2. Register it in `benchmark/benchmark.dart`

- `import '<name>.dart' as <name>;` next to the others.
- Add a `"<Display Name>": (size) => [...]` group to the matching map,
  using the README's algorithm name, **cipherlib first**:
  - `streamCiphers`: `"ChaCha20"`, `"ChaCha20 / Poly1305"`, ...
  - `aesModes`: one group per key size, `"AES-128 / <MODE>"`,
    `"AES-192 / <MODE>"`, `"AES-256 / <MODE>"`, in mode order.
  - `blockCiphers`: `"<Cipher>-<bits> / <MODE>"` per key size.
  - KEMs: `mlkem.kemGroups`, one entry per parameter set.
  A group is built only when its column is measured, so the inputs of other
  groups do not stay live; keep the `(size) => [...]` closures.
- A new package needs a `- **Name** : https://pub.dev/packages/...` line in
  `writeHeaders()` and an entry under `dev_dependencies` only (never
  `dependencies`), with a version range like the others. A package that does
  not support Dart 2.19 also needs the CI step that removes it on 2.19 (see
  `pqcrypto` in `.github/workflows/test.yml`).

## 3. Check

Benchmarks take minutes and load the machine: run them only when the
maintainer asks.

```sh
dart analyze --fatal-infos                   # benchmark/ is analyzed too
dart run benchmark/<name>.dart --quick --verify   # the file on its own, JIT
dart run microbench benchmark/<name>.dart    # the same, compiled to native
dart run benchmark/benchmark.dart --quick --filter='<Display Name>'
                                             # its rows in the suite's tables
```

Read the output: every library should produce a speed, and the ratios should
be plausible against the neighbouring rows in BENCHMARK.md. A wildly faster
competitor usually means it skipped work (no decrypt, no tag, key setup
outside `run()`, a buffered `processBytes`); `--verify` catches most of it.

**Never commit a regenerated BENCHMARK.md** unless you are on one of the
maintainer's reference machines (the ones `sh scripts/benchmark.sh` and
`scripts\benchmark.bat` name in their footer) and were asked to.
Leave BENCHMARK.md for the maintainer.
