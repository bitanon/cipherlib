---
name: new-cipher
description: Add a cipher, AES mode or AEAD variant to cipherlib end to end: implementation, barrel wiring, KAT-first tests, parity, benchmark, README, CHANGELOG. Use for any new algorithm, even when cipherlib is not named.
---

# Add a new cipher to cipherlib

Follow every step in order; together they are the definition of done for a
new algorithm (AGENTS.md §5). Do not skip the KAT step — a
new algorithm without spec-sourced vectors must not be merged (AGENTS.md §0).

## Step 0 — Gather inputs (ask the maintainer if any is missing)

1. **Algorithm name** and the exact spec: RFC number + section, NIST
   publication, or a pinned reference-implementation URL (libsodium commit,
   golang/crypto file). "A blog post" is not a spec.
2. **Shape** — decide the base class now:
   - Keystream/XOR symmetric (encrypt == decrypt): `StreamCipher`
     (+ `SaltedCipher` mixin if it takes an IV/nonce). Model: `ChaCha20`.
   - Encrypt ≠ decrypt: `CipherPair`/`StreamCipherPair` with separate
     `...Encrypt`/`...Decrypt` ciphers. Model: `AESInCBCMode`.
   - Authenticated: `AEADStreamCipher<Cipher, Poly1305>` attached via an
     extension. Model: `ChaCha20Poly1305`.
   - New AES block mode: one file in `lib/src/algorithms/aes_modes/`, a
     factory method on the `AES` class in `lib/src/aes.dart`. Model: `cbc.dart`.
3. **KAT source** — where the known-answer vectors come from. Preferred, in
   order: the defining RFC/NIST spec itself → Project Wycheproof → libsodium
   test suite → golang/crypto test vectors. Record the URL; it goes into a
   code comment.
4. **Valid input sizes** — exact allowed key lengths, nonce lengths, counter
   semantics (width, starting value, position in state), tag size. Write them
   down before coding; they drive the factory validation AND the validation
   tests.

## Step 1 — Implementation file

Create `lib/src/algorithms/<name>.dart` (or `aes_modes/<name>.dart`):

```dart
// Copyright (c) <current year>, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/src/core/cipher.dart';
import 'package:cipherlib/src/utils/typed_data.dart';
import 'package:hashlib/random.dart' show randomBytes;

const int _mask32 = 0xFFFFFFFF;

/// <Name> is a ... (one-sentence description).
///
/// This implementation is based on the [<Spec-Name>][spec]
///
/// [spec]: <spec URL>
final class <Name> extends StreamCipher with SaltedCipher {
  @override
  String get name => "<Name>";

  final Uint8List key;

  @override
  final Uint8List iv;

  const <Name>._(this.key, this.iv);

  /// Creates an instance with a [key] and [nonce].
  ///
  /// Parameters:
  /// - [key] : Either 16 or 32 bytes key.
  /// - [nonce] : ... bytes nonce. (Default: random)
  factory <Name>(List<int> key, [List<int>? nonce]) {
    final key8 = validateLength('key', key, {16, 32});
    nonce ??= randomBytes(/* size */);
    final nonce8 = validateLength('nonce', nonce, {/* sizes */});
    return <Name>._(key8, nonce8);
  }

  @override
  Uint8List convert(List<int> message) {
    // ...
  }

  @override
  Stream<Uint8List> bind(Stream<List<int>> stream) async* {
    // process chunks; ALWAYS `yield result.sublist(0)` — independent buffers
  }
}
```

House rules that apply here (from AGENTS.md §3.3, §4):

- No Dart syntax newer than 3.0. The class is `final` (AGENTS.md §3.3).
- Validate in the `factory`, throw `ArgumentError.value(v, 'name', 'length
  must be ...')`. Never throw strings.
- Convert inputs to `Uint8List` exactly once at the factory boundary. If the
  spec requires the cipher to own the buffer (it will be mutated, e.g. by
  `resetIV`), copy explicitly with `.sublist(0)` — see XSalsa20's constructor.
- Hot state: `Uint32List` aliased with `Uint8List.view(state32.buffer)`;
  unrolled rounds with locals `s0..s15`; C-style loops with pre-declared ints;
  `@pragma('vm:prefer-inline')` + `@pragma('dart2js:tryInline')` on small hot
  functions. Copy the style of `algorithms/chacha20.dart` line by line.
- Cross-file internals get `$` prefix (`$otk`, `$mac`); file-private gets `_`.
- **If the cipher derives a subkey from the nonce** (X-variant pattern) or
  feeds a MAC: override `resetIV()` to re-derive everything after
  `super.resetIV()`. Missing this causes keystream reuse (AGENTS.md §4.C2).
- For AEAD: create `final class <Cipher>Poly1305 extends AEADStreamCipher`
  plus an `extension <Cipher>ExtensionForPoly1305 on <Cipher>` with a
  `.poly1305()` method.

## Step 2 — Barrel wiring

1. Create `lib/src/<name>.dart`:

   ```dart
   // Copyright (c) <year>, Sudipto Chandra
   // All rights reserved. Check LICENSE file for details.

   import 'dart:typed_data';

   import 'package:cipherlib/src/algorithms/<name>.dart';

   export 'algorithms/<name>.dart' show <Name>;

   /// One-shot convenience. (Docs: what it does, Parameters block, Both
   /// [message] transform directions if symmetric.)
   @pragma('vm:prefer-inline')
   Uint8List <name>(List<int> message, List<int> key, {List<int>? nonce}) =>
       <Name>(key, nonce).convert(message);
   ```

   Naming: top-level function is lowercase-run-together (`xchacha20poly1305`
   style). `show` lists alphabetical (`combinators_ordering` lint). AES modes
   skip this step — they get a factory method on `AES` instead.

2. Add `export '<name>.dart';` to `lib/src/cipherlib_base.dart`, keeping the
   export list alphabetical.

## Step 3 — Canonical test file

Write and run the tests as the `testing` skill describes. Create
`test/<name>_test.dart` with the license header and this group skeleton,
each group named after the cipher (models: `test/chacha20_test.dart`,
`test/xsalsa20_poly1305_test.dart`):

```dart
void main() {
  group('<Name> parameters', () {
    test('name', () { /* expect(.name, "<SpecString>") */ });
    test('accepts empty message', () { /* returns empty */ });
    test('random nonce is used if nonce is null', () { /* two calls differ */ });
    // if derived-key: 'reset iv' test asserting subkey/subnonce/keypair/tag
    //   all change while key stays
  });

  group('<Name> known answers', () {
    // <KAT source URL + section> as a comment ABOVE each test
    test('<spec name> test vector', () {
      // fromHex inputs, compare with expect(toHex(actual), equals(toHex(expected)))
    });
  });

  group('<Name> round trip', () {
    test('encryption <-> decryption (convert)', () {
      for (int j = 0; j < 100; ++j) {
        // random key/nonce via randomBytes/randomNumbers; round-trip;
        // reason: '[size: $j]'
      }
    });
    // if it has a counter: group('counter increment', ...) crossing the
    // 32-bit and 64-bit boundaries (model: chacha20_test.dart)
  });

  group('<Name> paths agree', () {
    test('bind output matches convert output across uneven chunks', () async {});
    test('bind emits independent full chunks', () async {});
    test('cast is unsupported for StreamCipher', () {});
    test('constructor should not mutate caller key buffer', () {});
    test('input types agree: <Name>(key, nonce).convert(b)', () {
      expectInputTypesAgree((b) => <Name>(key, nonce).convert(b));
    });
  });

  group('<Name> rejection', () {
    test('The key should be either 16 or 32 bytes', () {
      for (int i = 0; i < 100; ++i) {
        // returnsNormally at valid sizes, throwsArgumentError otherwise,
        // always with reason: 'length: $i'
      }
    });
    // same sweep for nonce sizes; counter-rejection cases if applicable
  });
}
```

AEAD test files additionally need: sign/verify round-trip with random `aad`,
tamper → `throwsA(isA<StateError>())`, and — important — the encrypt-side and
decrypt-side macs must be asserted **different** (`isNot(equals(...))`);
`sign` MACs output, `verify` MACs input (AGENTS.md §4.E1).

Bulk vectors (more than ~5): put them in `test/fixtures/<name>_vectors.dart`
as the `testing` skill describes, named in camelCase after the cipher
(`xchacha20Vectors`): a `List<Map<String, String>>` with hex-string values,
source URL in a comment at the top. Model: `test/fixtures/xchacha20_vectors.dart`.

## Step 4 — Cross-library parity (if applicable)

If `pointycastle` or `cryptography` implements the algorithm:

- Add a comparison to `test/compare/pointycastle_test.dart` (or the file
  of the reference package; tagged `@Tags(['vm-only'])`),
  looping over ~100 random sizes.

If neither library supports it, note that in the summary and skip.

Always follow the `integration` skill: call the new class, its one-shot
function and every option from its section in `test_integration/src/`, and
run `dart run tool/check_integration_api.dart`.

## Step 5 — Benchmark

Follow the `benchmark` skill, part A: `benchmark/<name>.dart` plus its group in
`benchmark/benchmark.dart`. Do NOT regenerate `BENCHMARK.md`.

## Step 6 — Docs

- README: add a row to the matching table under `## 🧬 Supported
  algorithms`, with class + top-level function names (only symbols that
  actually exist — grep first) and the Source column (`RFC-8439`-style).
- `CHANGELOG.md`: a bullet under ✨ **New** in `# _next_`, as the
  `commit-and-changelog` skill describes. Never create a `# X.Y.Z` heading or touch the
  `pubspec.yaml` version.
- Example file in `example/` if the API shape is new (model:
  `example/chacha20_example.dart`).

## Step 7 — Gate

Run the `preflight` skill, including its KAT and coverage gates. All green
before declaring done. In the summary, list which KAT
source was used and which steps of this skill were satisfied or
intentionally skipped.
