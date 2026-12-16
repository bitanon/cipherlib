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
   - Keystream/XOR symmetric (encrypt == decrypt): a keyed object that
     takes the nonce and `counter` in each call, with `encrypt`/`decrypt`,
     `encryptor()`/`decryptor()` converters and `dispose()`. Model:
     `ChaCha20`.
   - Encrypt ≠ decrypt: a mode class that takes the IV in each call, with
     an `encryptor()`/`decryptor()` converter per direction whose sinks
     extend `BlockEncryptSink`/`BlockDecryptSink`. Model: `AESCBC`.
   - Authenticated: a keyed object that implements `AEAD`, over a private
     subclass of `AEADCore` (`lib/src/core/aead_core.dart`) whose `begin`
     returns an `AEADMessage`: the keystream and the MAC of one message.
     A Poly1305 AEAD extends `Poly1305AEAD`
     (`lib/src/core/poly1305_aead.dart`) with its `Poly1305Layout` and
     keystream. Models: `ChaCha20Poly1305`, and `AESGCM` for an AES mode.
   - New AES block mode: one `part` file in
     `lib/src/algorithms/aes_modes/`, listed in `lib/src/aes.dart`, with a
     method on the `AES` class there that shares its round keys. Model:
     `cbc.dart`.
3. **KAT source** — where the known-answer vectors come from. Preferred, in
   order: the defining RFC/NIST spec itself → Project Wycheproof → libsodium
   test suite → golang/crypto test vectors. Record the URL; it goes into a
   code comment.
4. **Valid input sizes** — exact allowed key lengths, nonce lengths, counter
   semantics (width, starting value, position in state), tag size. Write them
   down before coding; they drive the factory validation AND the validation
   tests.

## Step 1 — Implementation file

Create `lib/src/algorithms/<name>.dart` (or `aes_modes/<name>.dart`), a
`part` of its family library `lib/src/<family>.dart`, which holds the
imports:

```dart
// Copyright (c) <current year>, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../<family>.dart';

/// <Name> is a ... (one-sentence description).
///
/// This implementation is based on the [<Spec-Name>][spec]
///
/// [spec]: <spec URL>
final class <Name> {
  const <Name>._(this._state);

  /// Creates a <Name> cipher with a copy of the [key] of 32 bytes.
  ///
  /// Throws [ArgumentError] if [key] is not 32 bytes long.
  factory <Name>(List<int> key) => <Name>._(_<name>State(key));

  /// The key, then a last word that [dispose] sets to 1.
  final Uint32List _state;

  /// The name of the algorithm.
  String get name => '<SpecString>';

  /// Returns the [message] XORed with the keystream of the [nonce], from
  /// the block [counter]. Throws [ArgumentError] for a wrong nonce or a
  /// message past the counter's wrap, and [StateError] after [dispose].
  Uint8List encrypt(List<int> message,
      {required List<int> nonce, int? counter}) {
    // check the state is not disposed, the nonce and the length; then run
  }

  // decrypt, the same; encryptor() through CipherConverter with
  // once: 'nonce', returning Converter<List<int>, List<int>> (its lists
  // are Uint8List); decryptor() reusable; dispose() wipes _state.
}
```

House rules that apply here (from AGENTS.md §3.3, §4):

- No Dart syntax newer than 3.0. The class is `final` (AGENTS.md §3.3).
- Validate in the `factory` and at each call, through `lengthError` in
  `lib/src/core/checks.dart`, which names the parameter and its length,
  never the bytes. Never throw strings.
- Copy the key once, in the factory, into the state the cipher owns; read
  the nonce, IV and AAD into copies when a call or converter starts.
- Hot state: `Uint32List` words; unrolled rounds with locals `s0..s15`;
  C-style loops with pre-declared ints; `@pragma('vm:prefer-inline')` +
  `@pragma('dart2js:prefer-inline')` on small hot functions. Copy the style of
  `algorithms/chacha20.dart` line by line.
- Package-internal names get the `$` prefix; file-private gets `_`.
- One engine per mode: the converter's sink runs each chunk in one pass,
  a 32-bit word at a time, writes a new list per chunk and carries only
  the state the next chunk needs; `encrypt` runs the same engine over the
  whole message. Keep a separate one-shot loop only where an A/B shows the
  engine slower.
- **The nonce goes in each call**, never in the object. A subkey derived
  from the nonce (X-variant pattern) is made per call, from the nonce
  given. The counter refuses to wrap: check the message length before any
  output, and each stream chunk before its output.
- For AEAD: `final class <Name> implements AEAD`, like
  `ChaCha20Poly1305` or `AESGCM`. A private subclass of `AEADCore` gives
  its sizes, `maxLength`, `check()` and `begin`, and the class delegates
  `encrypt`, `decrypt`, `encryptDetached`, `seal`, `open` and the String
  forms to it. A MAC that reads the message rather than the ciphertext
  sets `macsMessage` (model: `AESCCM`); such an AEAD gets no
  `encryptor` or `unverifiedDecryptor`. One whose decrypt needs the
  received tag first, as a synthetic-IV mode does, overrides
  `AEADMessage.decrypt` (model: `AESGCMSIV`).
  Its message's `erase()` zeroes the keystream, MAC state and any subkey
  of that message, and the core's `eraseKey()` zeroes the key of a
  cipher `streamCore` made (AGENTS.md D4).
  Every AEAD has the chunked `sealer` and `opener`: the class delegates
  them to the core, which gives the format its `streamName` (a new name,
  never one in use), `streamKey()` (a copy of the key) and
  `streamCore(key)` (the same algorithm under a key, with a 12- or 24-byte
  nonce and a 16-byte tag). A form the format cannot take throws from
  `checkStream()` (model: `ChaCha20Poly1305.original`). Document the new
  name in the README format section.
  Show only the class in the export, and run it through
  `expectAEADContract` (`test/aead_contract.dart`) and
  `expectAEADChunkedContract` (`test/aead_chunked_contract.dart`), plus
  `expectAEADStreamContract` (with its `tagSize`) when it has `encryptor`
  and `unverifiedDecryptor`.
- Add each converter method to the pipes of
  `test/regression/converter_output_test.dart`.

## Step 2 — Barrel wiring

1. Add `part '<path>.dart';` to the family library (`lib/src/<family>.dart`,
   such as `lib/src/chacha20.dart`). A new family gets a new library that
   holds the imports and the `part` lines. There are no one-shot functions.
   AES modes get a method on `AES` in `lib/src/aes.dart`.

2. Add the class to its library's `show` list in
   `lib/src/cipherlib_base.dart`, or a new
   `export '<family>.dart' show <Name>;`, keeping the lists alphabetical
   (`combinators_ordering` lint).

## Step 3 — Canonical test file

Write and run the tests as the `testing` skill describes. Create
`test/<name>_test.dart` with the license header and this group skeleton,
each group named after the cipher (models: `test/chacha20_test.dart`,
`test/xsalsa20_poly1305_test.dart`):

```dart
void main() {
  // The contract: name, counter, wrap refusal, streams, input types and
  // copies, dispose and rejection.
  expectStreamCipherContract(/* name, sizes, create, longNonce, ... */);

  group('<Name> known answers', () {
    // <KAT source URL + section> as a comment ABOVE each test
    test('<spec name> test vector', () {
      // fromHex inputs, compare with expect(toHex(actual), equals(toHex(expected)))
    });
  });

  // A form with no outside vector: pin its output, recorded from a
  // reference build, as SHA-256 digests (model: 'ChaCha20 matches 0.9').
}
```

A stream cipher of the 0.10 shape runs `expectStreamCipherContract`
(`test/stream_cipher_contract.dart`); a 32-bit counter form adds
`nonce32Size`. Model: `test/chacha20_test.dart`. AEAD test files run
`expectAEADContract` (`test/aead_contract.dart`: round trips, seal and
open, a change at every byte, a cut input, a wrong or short tag, nonce
rejection and `dispose()`), `expectAEADChunkedContract`
(`test/aead_chunked_contract.dart`: `sealer` and `opener` against the
stream built by hand), and `expectAEADStreamContract` when the AEAD
has `encryptor` and `unverifiedDecryptor`. They check combined and
detached known answers from both references, the construction from the
raw cipher and `poly1305auth`, and key rejection. Model:
`test/chacha20_poly1305_test.dart`.

A test that needs an internal, such as a core or a `$` hook, imports it
from `package:cipherlib/src/` (model: `test/core/aes_core_test.dart`);
never add an internal to the barrel's `show` list for a test.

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

Always follow the `integration` skill: call the new class and every
option from its section in `test_integration/src/`, and run
`dart run tool/check_integration_api.dart`.

## Step 5 — Benchmark

Follow the `benchmark` skill, part A: `benchmark/<name>.dart` plus its group in
`benchmark/benchmark.dart`. Do NOT regenerate `BENCHMARK.md`.

## Step 6 — Docs

- README: add a row to the matching table under `## 🧬 Supported
  algorithms`, with the class name (only symbols that actually exist:
  grep first) and the Source column (`RFC-8439`-style).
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
