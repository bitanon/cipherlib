---
name: add-benchmark
description: Add a cipherlib benchmark: benchmark/<name>.dart and its group in benchmark/benchmark.dart. Use for a new cipher, mode, AEAD or KEM, a competing package, or "add benchmarks". For before/after numbers use benchmark.
argument-hint: "<algorithm> [competing package]"
---

# Add a benchmark: one file, one registration

A benchmark is done when it runs on its own **and** appears in the suite that
generates BENCHMARK.md. Copy the closest existing file:

| Kind | Model | Shape |
|---|---|---|
| Stream cipher | `benchmark/chacha20.dart` | one size argument |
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
comparable exists, a cipherlib-only benchmark is fine (XOR, XSalsa20 and
XChaCha20 have only the cipherlib column). Never add a
dependency just to have a peer; a new dev dependency needs the maintainer's
approval first (AGENTS.md).

- Header: the `// Copyright (c) <year>, Sudipto Chandra` lines.
- Imports: `package:cipherlib/cipherlib.dart`, each compared package with a
  short prefix (`as pc`, `as crypto`, `as pqc`), then `'_base.dart'`.
- One class per library, named `CipherlibBenchmark`,
  `PointyCastleBenchmark`, `CryptographyBenchmark` (KEMs:
  `Cipherlib<Op>Benchmark`, `Pqcrypto<Op>Benchmark`). The name passed to
  `super` is the library as the table shows it: `'cipherlib'`,
  `'PointyCastle'`, `'cryptography'`, `'pqcrypto'`.
- Inputs are fixed bytes built in the constructor, the same in every class:
  `Uint8List.fromList(List.filled(size, 0x3f))` for the message, `0x9f` for
  the key, `0x2f` for a nonce, `0x87` for an IV. Never random: every library
  must process identical bytes.
- `run()` does the whole operation a user would call and returns the result.
  Construct the cipher inside `run()` (`ChaCha20(key, nonce).convert(input)`)
  so key setup is measured for every library alike.
- **Two-direction modes** (CBC, ECB, GCM, CCM, ...) encrypt **and** decrypt
  half the payload (`List.filled(size >> 1, ...)`), so one run processes
  `size` bytes and the throughput stays comparable with the stream ciphers.
- `main()` prints a `--------- <Name> ----------` heading and loops over
  `[1 << 20, 1 << 10, 1 << 5]`, printing `---- message: ${formatSize(size)} ----`
  and calling `CipherlibBenchmark(size).measureDiff([...others])`. Keyed
  families repeat that per key size (`[AES-128]`, `[AES-192]`, `[AES-256]`).

## 2. Register it in `benchmark/benchmark.dart`

- `import '<name>.dart' as <name>;` next to the others.
- Add a group to the matching builder, using the README's algorithm name.
  **cipherlib is listed first**: it is the baseline for every ratio.
  - `buildStreamCiphers`: `"ChaCha20"`, `"ChaCha20 / Poly1305"`, ...
  - `buildAESModes`: one group per key size, `"AES-128 / <MODE>"`,
    `"AES-192 / <MODE>"`, `"AES-256 / <MODE>"`, in mode order.
  - `buildBlockCiphers`: `"<Cipher>-<bits> / <MODE>"` per key size.
  - `buildPqcGroups`: one entry per parameter set, per operation.
- A new package needs a `- **Name** : https://pub.dev/packages/...` line in
  `dumpHeaders()` and an entry under `dev_dependencies` only (never
  `dependencies`), with a version range like the others. A package that does
  not support Dart 2.19 also needs the CI step that removes it on 2.19 (see
  `pqcrypto` in `.github/workflows/test.yml`).

## 3. Check

```sh
dart analyze --fatal-infos                          # benchmark/ is analyzed too
sh scripts/compiled.sh benchmark/<name>.dart        # scripts\compiled.bat on Windows
```

`compiled.sh` runs `test/<name>_test.dart` first, then compiles the benchmark
to an exe and runs it. Read the output: every library should produce a speed,
and the ratios should be plausible against the neighbouring rows in
BENCHMARK.md. A wildly faster competitor usually means it skipped work
(no decrypt, no tag, key setup outside `run()`); make the work identical.

**Never commit a regenerated BENCHMARK.md** unless you are on one of the
maintainer's reference machines (the ones `sh scripts/benchmark.sh` and
`scripts\benchmark.bat` name in their footer) and were asked to.
Leave BENCHMARK.md for the maintainer.
