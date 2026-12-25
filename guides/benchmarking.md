# Benchmarking

Speed is one of cipherlib's promises, so a change made for speed comes with
numbers, and a change made for anything else must not lose any. This guide
covers the benchmark suite, how to measure a change against the code before
it, how to add a benchmark, and how `BENCHMARK.md` is made.

## The suite

```text
benchmark/
  benchmark.dart   the full suite: stream ciphers and their AEADs, AES
                   modes, CMAC, key wrap and FF1, Blowfish and Twofish,
                   ML-KEM, X-Wing, MLKEM1024-P384, FrodoKEM, X25519, ECDH,
                   DH and ECDSA
  <cipher>.dart    one cipher or mode's benchmarks, runnable on its own
  streams.dart     streams and chunked streams against one-shot calls
  aes_keygen.dart  AES key expansion, outside the suite
  _common.dart     messageSizes, measureTable, measureSizes
```

The benchmarks use [microbench](https://pub.dev/packages/microbench). Each
library gets one benchmark class per file, such as `CipherlibBenchmark`,
`CryptographyBenchmark` and `PointyCastleBenchmark` in
`benchmark/aes_cbc.dart`, and each row is named by its library:
`'cipherlib'`, `'cryptography'`, `'PointyCastle'`, `'pqcrypto'`. cipherlib
comes first in every suite, so the other rows show their speed as a ratio
of it. Ciphers and CMAC run on messages of 1 MiB, 1 KiB and 32 bytes.
ML-KEM, X-Wing, MLKEM1024-P384 and FrodoKEM report how many key pairs,
encapsulations and decapsulations they make per second, X25519, ECDH and DH
how many key pairs
and shared secrets, ECDSA how many key pairs, signatures and checks, RSA how
many signatures and checks of each scheme, and how many 32-byte keys
RSAES-OAEP encrypts and decrypts and RSA-KEM encapsulates and decapsulates,
with a key read once, and AES key wrap how many 32-byte keys it wraps and
unwraps.

## Measure a change

Measure one cipher, before and after, with the same command:

```sh
dart run microbench benchmark/aes_cbc.dart --quick
dart run benchmark/benchmark.dart --quick --filter='AES-128 / CBC /'
```

The first compiles one file to a native executable and runs it. The second
runs, on the JIT, the rows of the full suite whose `title / suite / row`
matches the filter. `--quick` is for a first look; for numbers to report,
use the default length or `--full`, on an idle machine, one benchmark at a
time. Add `--verify` to check that every row of a suite returned the same
bytes.

A speed change also proves its output is unchanged. Run the known-answer
tests of the code you touched first, and the whole suite on the VM and on
node after:

```sh
dart test -p vm test/aes_cbc_test.dart
dart test -p vm
dart test -p node
```

What to measure:

- **The VM first.** Speed on the VM comes first. `arith_32bit.dart` of
  ML-KEM, of X25519 and of the curves runs only on the web, and so does
  FrodoKEM's `matrix_32bit.dart`, so a change there is measured on node.
- **Everything that shares the code.** A change to `lib/src/utils/`, to a
  block mode's base or to the AES core touches many ciphers: measure
  AES-CBC, AES-GCM and ChaCha20 at least.
- **Streams.** A change to a converter or to `CipherSink` also runs
  `benchmark/streams.dart`.
- **The 1 MiB column.** A change beyond 5% there is a signal. The 32-byte
  column is noisy.
- **Rows you did not touch.** If an untouched row moves, the cause may be
  code placement rather than your change: confirm it with aligned builds
  before you claim a gain.

## Against the code before it

To compare with the last commit, build it in a second worktree, and never
stash or check out over your own changes. Where the compiler puts a loop
can move an unchanged loop by tens of percent between builds, so compile
both sides with every loop aligned:

```sh
mkdir -p build
git worktree add ../cipherlib-baseline HEAD
cp pubspec.lock ../cipherlib-baseline/
cd ../cipherlib-baseline
dart pub get
dart compile exe --extra-gen-snapshot-options=--align-all-loops \
  benchmark/aes_cbc.dart -o ../cipherlib/build/before
cd ../cipherlib
git worktree remove --force ../cipherlib-baseline
dart compile exe --extra-gen-snapshot-options=--align-all-loops \
  benchmark/aes_cbc.dart -o build/after
build/before --save=build/before.jsonl
build/after --baseline=build/before.jsonl --save=build/after.jsonl
```

On Windows, name the two programs `before.exe` and `after.exe`.
`pubspec.lock` is not committed, so the copy keeps the packages of both
sides the same. `--extra-gen-snapshot-options` does not show in
`dart compile exe --help`, but the compiler takes it. The second run prints
the before, the after and the change of every cell, and calls a cell a
regression when it is slower by more than the threshold, 5% unless you pass
`--threshold`. To compare the two saved runs again without measuring:

```sh
dart run microbench diff build/before.jsonl build/after.jsonl
```

For a first look, `dart run microbench benchmark/aes_cbc.dart` on both
sides, with `--save` and `--baseline` as above, does the same work without
aligned builds.

## On the web

The VM numbers say nothing about code that only the web runs, such as
`arith_32bit.dart` of ML-KEM, of X25519 and of the curves. V8 can also
put a whole process into a slow mode, so measure such a change on node in
six processes a side. In the baseline worktree, then in your own:

```sh
dart run microbench benchmark/mlkem.dart --target=js --processes=6 \
  --save=../cipherlib/build/before.jsonl
dart run microbench benchmark/mlkem.dart --target=js --processes=6 \
  --baseline=build/before.jsonl
```

The runner pools the samples of the six processes. This needs microbench
0.10.3 or later.

## Add a benchmark

1. Copy the shape of `benchmark/chacha20.dart` (a stream cipher),
   `benchmark/chacha20_poly1305.dart` (an AEAD), `benchmark/aes_cbc.dart`
   (an AES mode, with a key size), `benchmark/blowfish_cbc.dart` (a
   Blowfish or Twofish mode) or `benchmark/mlkem.dart` (a KEM, one class
   per operation).
2. Use the same fixed input in every class: a message of `0x3f` bytes, a
   key of `0x9f`, a nonce of `0x2f` and an IV of `0x87`.
3. In `run()`, make the cipher and call it the way its users do, such as
   `ChaCha20(key).encrypt(input, nonce: nonce)`, and return the bytes it
   gives. An AEAD returns its ciphertext and tag, as cipherlib's `encrypt`
   does.
4. The benchmark of a mode such as ECB, CBC, GCM or CCM encrypts and then
   decrypts half the message, so that one run handles as many bytes as a
   stream cipher does.
5. Make every library do the same work. PointyCastle's `processBytes`
   makes no tag until `doFinal`, its `PaddedBlockCipher` pads CTR, CFB and
   OFB where cipherlib does not, and the counters must have the same
   width.
6. Register it in `benchmark/benchmark.dart`, next to its family: a stream
   cipher or its AEAD in `streamCiphers`, an AES mode in `aesModes` with one
   suite per key size, a Blowfish or Twofish mode in `blockCiphers`.

The `cryptography` package is asynchronous, so every class in a file that
uses it extends `AsyncBenchmark`. A new package to compare with is a new
dev dependency: ask the maintainer first, and if it does not support Dart
3.0, CI needs a step that removes it there, as it does for `pqcrypto`.

## The streams benchmark

`benchmark/streams.dart` measures the cost of streaming. Its first table
runs each cipher over 1 MiB in one call and as a stream of 64 KiB chunks;
its second runs each AEAD in one call and through `sealer` and `opener`. A
stream row should stay within 15% of its one-shot row. It is not part of
`BENCHMARK.md`.

```sh
dart run microbench benchmark/streams.dart --quick --verify
```

## BENCHMARK.md

`BENCHMARK.md` and the tables in the README come from the maintainer's
reference machines, and the last line of the file, `> Measured on ...`,
names the one that made it. Numbers from any other machine never go into
it, and runs are never mixed or picked.

```sh
sh scripts/benchmark.sh      # or scripts\benchmark.bat on Windows
```

It runs the VM tests, compiles `benchmark/benchmark.dart`, runs it with
`--full`, writes `BENCHMARK.md`, and saves the run to
`build/benchmark.jsonl`. Then `dart run tool/sync_benchmark_readme.dart`
copies the tables into the README between `<!-- file: BENCHMARK.md -->` and
`<!-- end BENCHMARK.md -->`. Leave both to the maintainer.

## Next

- [Vocabulary](vocabulary.md): the words these guides use.
- [Performance and platforms](performance-and-platforms.md): what the
  numbers mean for users, on the VM and the web.
- [Testing](testing.md): the tests that prove a faster cipher gives the
  same bytes.

[All guides](README.md) · Next: [Vocabulary](vocabulary.md)
