# Contributing

How to set up cipherlib, the checks every change passes, and the places a
new cipher touches. [Architecture](architecture.md) explains the code, and
[AGENTS.md](../AGENTS.md), the repository's rules, holds every rule in full.

## Set up

```sh
git clone https://github.com/bitanon/cipherlib.git
cd cipherlib
dart pub get
```

Each script in `scripts/` has a `.sh` and a `.bat` twin, so every command
below also runs on Windows. Run `sh scripts/globals.sh` once to install the
coverage tools.

## While you work

Run the VM tests, which are the quickest, on the files you change:

```sh
dart test -p vm
dart test -p vm test/chacha20_test.dart
dart test -p vm -N "known answers"
```

Finish with the whole suite, even for a change that looks local: the tests
in `test/core/`, `test/compare/`, `test/regression/` and
`test/padding_test.dart` run every cipher through the code they share.

Plain `dart test` runs the suite on the VM and on node, as
`dart_test.yaml` sets. Run it, and the wasm tests, once a change is done,
and always for a change to `lib/src/algorithms/mlkem/arith_32bit.dart`,
which only the web runs.

## Before a change is ready

| Check         | Command                                                            | Passes when                      |
| ------------- | ------------------------------------------------------------------ | -------------------------------- |
| Format        | `dart format --output=none --set-exit-if-changed .`                | It exits with 0.                 |
| Analyze       | `dart analyze --fatal-infos`                                       | It finds no issues at all.       |
| VM and node   | `dart test`                                                        | Every test passes.               |
| Wasm          | `dart test -P wasm`, on its own, with no other command chained     | Every test passes.               |
| Integration   | `cd test_integration && dart pub get && dart run main.dart`        | It prints `All checks passed.`   |
| API coverage  | `dart run tool/check_integration_api.dart`                         | The app names every API element. |
| Example       | `dart run example/cipherlib_example.dart`                          | It runs without an error.        |
| API docs      | `dart doc --output build/doc`                                      | It prints no warnings.           |
| Line coverage | `sh scripts/coverage.sh`, then `dart run tool/check_coverage.dart` | `lib/` is at 100%.               |

CI runs format, analyze, the tests on the VM and node on the stable SDK and
on Dart 3.0, the wasm tests, the integration app, coverage and pana. It does
not run the API coverage check, the line coverage check or the examples, so
run those yourself. On Dart 3.0, CI removes `pqcrypto`, which needs a newer
SDK, and skips the tests tagged `stable-only`.

## House rules

- The SDK floor is Dart 3.0. Do not use extension types, digit
  separators, wildcard variables or null-aware elements, which came later:
  they pass on your SDK and fail in CI.
- Add no runtime dependency. hashlib, the only one, gives cipherlib
  Poly1305, HKDF, `HashDigest`, random bytes and the codecs.
- Never add an `// ignore:` comment or weaken a lint. `comment_references`
  wants every `[Symbol]` in a doc comment to resolve, and
  `combinators_ordering` wants every `show` list in alphabetical order.
- Every file in `lib/src/` starts with this header, with the year it was
  made:

  ```dart
  // Copyright (c) <year>, Sudipto Chandra
  // All rights reserved. Check LICENSE file for details.
  ```

- Errors keep their types and messages: the tests assert them exactly. An
  error names the parameter and its length, never a key, nonce, keystream
  or state.
- A table that follows a line `// Output from ...` is generated. Change the
  tool in `tool/`, run it, and paste what it prints.

## Changing what a cipher outputs

Data encrypted by one release must decrypt in every later one, so a change
to the output of an existing cipher is a breaking change. That includes a
changed keystream, counter, tag or padding, even to fix a spec violation.
Write a test that shows the change, citing the spec, and open an issue to
decide it before changing the code. The format of `sealer` and `opener` is
frozen: it changes only with a new version string, as
[The stream format](stream-format.md) explains.

## Fixing a bug

1. Write a test that fails because of the bug, with the expected value
   from an outside source: a spec vector or another implementation.
2. Fix the cause, not the symptom, and check the ciphers that share the
   code for the same bug: the Poly1305 AEADs share
   `core/poly1305_aead.dart`, every AEAD shares `core/aead_core.dart`, and
   the padded modes share `core/block_modes.dart`.
3. The test passes, and every check above stays green.

## Adding a cipher

A new cipher, AES mode or AEAD touches these places, in order:

1. **Spec and vectors.** Find the spec, its test vectors, and a second
   source of answers. Prefer the spec itself, then Project Wycheproof, then
   libsodium's tests, then Go's `x/crypto` vectors. Write down the key,
   nonce, counter and tag sizes before you write code.
2. **Code.** A `part` file in `lib/src/algorithms/`, or in
   `lib/src/algorithms/aes_modes/` for an AES mode, which also gets a
   method on `AES`. Model a stream cipher on `ChaCha20`, a block mode on
   `AESCBC`, and an AEAD on `ChaCha20Poly1305` or `AESGCM`.
3. **Export.** Add the `part` line to its family library in `lib/src/`, the
   class to that library's `show` list in `lib/src/cipherlib_base.dart`,
   and a `{@category ...}` line to its doc comment, the same as its
   neighbors.
4. **Tests.** `test/<name>_test.dart` with the cited vectors, run through
   the contract tests of its shape, and its converters added to
   `test/regression/converter_output_test.dart`. More than about five
   vectors go into `test/fixtures/<name>_vectors.dart`.
5. **Comparison.** If pointycastle or cryptography has the cipher, a test in
   `test/compare/pointycastle_test.dart` over about 100 random sizes.
6. **Integration.** Calls in `test_integration/src/` for the class and
   every option, so that `dart run tool/check_integration_api.dart` passes.
7. **Benchmark.** `benchmark/<name>.dart`, and its rows in
   `benchmark/benchmark.dart`, as [Benchmarking](benchmarking.md)
   describes. Leave `BENCHMARK.md` as it is.
8. **README.** A row in the "Supported algorithms" tables, with its source.
   A new AEAD also gets a new `streamName`, never one in use, listed with
   the others in the README recipe "Large files, checked chunk by chunk".
9. **CHANGELOG.** A bullet under `# _next_`.

## Speed

A change made for speed comes with numbers from before and after, from the
same machine, and the same output. Speed on the VM comes first; the web
must stay correct, and its speed comes second.
[Benchmarking](benchmarking.md) covers measuring a change. `BENCHMARK.md`
and the README tables made from it are regenerated on the maintainer's
reference machines only.

## CHANGELOG

Every change that users can see gets a bullet under `# _next_` at the top
of `CHANGELOG.md`, in its group: Breaking Changes, New, Improvements,
Performance, Fixes, Documentation or Dependencies. A breaking change shows
how to move, as `old` -> `new`, and a speed gain gives its numbers. A newer
hashlib goes under Dependencies. Tests, tooling, CI and benchmark results
get no bullet. A released `# X.Y.Z` section is never edited.

## Docs

- `README.md` embeds files from `example/` after a `<!-- file: <path> -->`
  line, and the tables of `BENCHMARK.md`. Change an example and its embed
  together, and run every example you change.
- Name only symbols that exist: search `lib/` before you write one.
- The guides live in `guides/`, listed in [guides/README.md](README.md),
  and bitanon.dev builds a page from each. Four of them are also the pages
  of the API reference's categories, set in `dartdoc_options.yaml`. Run the
  code a guide shows, and show what it printed.
- `screenshots/` holds the images pub.dev shows (`screenshots:` in
  `pubspec.yaml`): `showcase.png`, the output of
  `example/showcase_example.dart`, and `benchmark.png`, rows of
  `BENCHMARK.md`. Capture them again when what they show changes.

## Report a security issue

Do not open a public issue for a flaw. [SECURITY.md](../SECURITY.md)
explains how to report one privately, from the repository's Security tab.

## Next

- [Testing](testing.md): where the answers in the tests come from, and the
  contract tests every cipher runs.
- [Benchmarking](benchmarking.md): measure a change, and add a benchmark.
- [Architecture](architecture.md): the code a change lands in.

[All guides](README.md) · Next: [Testing](testing.md)
