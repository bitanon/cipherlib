---
name: new-cipher
description: Add a cipher, AES mode or AEAD variant to cipherlib end to end: implementation, barrel wiring, KAT-first tests, parity, benchmark, README, CHANGELOG. Use for any new algorithm, even when cipherlib is not named.
---

# Add a new cipher to cipherlib

Every step, in order: together they are the definition of done for a new
algorithm (AGENTS.md §5). An algorithm without spec-sourced vectors must
not be merged (AGENTS.md §0).

## Step 0: gather inputs (ask the maintainer if any is missing)

1. **The exact spec:** RFC number and section, NIST publication, or a
   pinned reference implementation. A blog post is not a spec.
2. **The shape,** which decides the base class:
   - Keystream cipher (encrypt == decrypt): a keyed object that takes the
     nonce and `counter` in each call, with `encrypt`/`decrypt`,
     `encryptor()`/`decryptor()` converters and `dispose()`. Model:
     `ChaCha20`.
   - Encrypt ≠ decrypt: a mode class that takes the IV in each call, with
     a converter per direction whose sinks extend
     `BlockEncryptSink`/`BlockDecryptSink`. Model: `AESCBC`.
   - Authenticated: a keyed object that implements `AEAD`, over a private
     subclass of `AEADCore` (`lib/src/core/aead_core.dart`) whose `begin`
     returns an `AEADMessage`. A Poly1305 AEAD extends `Poly1305AEAD`
     with its `Poly1305Layout` and keystream. Models: `ChaCha20Poly1305`,
     `AESGCM`.
   - AES block mode: one `part` file in `lib/src/algorithms/aes_modes/`,
     listed in `lib/src/aes.dart`, with a method on the `AES` class that
     shares its round keys. Model: `cbc.dart`.
3. **The KAT source,** in order of preference: the defining spec,
   Project Wycheproof, libsodium's tests, golang/crypto's vectors. Its URL
   goes into a code comment.
4. **The valid input sizes:** key and nonce lengths, counter width, start
   and position in the state, tag size. They drive the factory's
   validation and the rejection tests.

## Step 1: implementation

`lib/src/algorithms/<name>.dart` (or `aes_modes/<name>.dart`), a `part` of
its family library `lib/src/<family>.dart`, which holds the imports. Copy
the style of the model file line by line.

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

  // encrypt and decrypt (check disposed, the nonce and the length, then
  // run); encryptor() through CipherConverter with once: 'nonce';
  // decryptor(); dispose() wipes _state.
}
```

House rules (AGENTS.md §3.3, §4):

- Dart 3.0 syntax only; the class is `final`; `$name` is
  package-internal, `_name` file-private.
- Validate in the `factory` and at each call through `lengthError`
  (`lib/src/core/checks.dart`), which names the parameter and its length,
  never the bytes.
- Copy the key once, in the factory; read the nonce, IV and AAD into
  copies when a call or converter starts. **The nonce goes in each call,**
  never in the object; a subkey derived from it is made per call.
- The counter refuses to wrap: check the message length before any
  output, and each stream chunk before its output.
- Hot state in `Uint32List` words, rounds unrolled on locals, C-style
  loops, both prefer-inline pragmas on small hot functions.
- One engine per mode: the converter's sink runs each chunk in one pass,
  a word at a time, writes a new list per chunk and carries only the
  state the next chunk needs; `encrypt` runs the same engine.
- **An AEAD** is `final class <Name> implements AEAD` and delegates
  `encrypt`, `decrypt`, `encryptDetached`, `seal`, `open`, the String
  forms, `sealer` and `opener` to a private subclass of `AEADCore`, which
  gives its sizes, `maxLength`, `check()` and `begin`.
  - A MAC that reads the message, not the ciphertext, sets `macsMessage`
    (model: `AESCCM`) and has no `encryptor` or `unverifiedDecryptor`.
    One whose decrypt needs the received tag first overrides
    `AEADMessage.decrypt` (model: `AESGCMSIV`).
  - Its message's `erase()` zeroes the keystream, MAC state and subkeys
    of that message, and `eraseKey()` the key of a cipher `streamCore`
    made (AGENTS.md D4).
  - For the chunked stream the core gives `streamName` (a new name, never
    one in use, documented in the README format section), `streamKey()`
    and `streamCore(key)` (a 12- or 24-byte nonce, a 16-byte tag). A form
    the format cannot take throws from `checkStream()` (model:
    `ChaCha20Poly1305.original`).
- Add each converter method to the pipes of
  `test/regression/converter_output_test.dart`.

## Step 2: barrel wiring

Add `part '<path>.dart';` to the family library (a new family gets a new
library that holds the imports and the `part` lines), and the class to its
`show` list in `lib/src/cipherlib_base.dart`, alphabetical. There are no
one-shot functions.

## Step 3: tests

Follow the `testing` skill. `test/<name>_test.dart`, each group named
after the cipher (models: `test/chacha20_test.dart`,
`test/chacha20_poly1305_test.dart`):

- **The contract:** a stream cipher runs `expectStreamCipherContract`
  (`nonce32Size` for a 32-bit counter form); an AEAD runs
  `expectAEADContract`, `expectAEADChunkedContract`, and
  `expectAEADStreamContract` (with its `tagSize`) when it has `encryptor`
  and `unverifiedDecryptor`.
- **Known answers,** the source's URL and section in a comment above each
  test; more than about 5 vectors go in
  `test/fixtures/<name>_vectors.dart` (model:
  `test/fixtures/xchacha20_vectors.dart`). An AEAD checks combined and
  detached answers, and its construction from the raw cipher.
- **A form with no outside vector:** pin its output, recorded from a
  reference build, as SHA-256 digests (model: 'ChaCha20 matches 0.9').
- A test that needs an internal imports it from `package:cipherlib/src/`;
  never add one to the barrel for a test.

## Step 4: parity and integration

If `pointycastle` or `cryptography` implements it, add a comparison to
`test/compare/` (tagged `vm-only`) over about 100 random sizes; otherwise
say so in the summary. Then follow the `integration` skill: call the class
and every option from `test_integration/src/`, and run
`dart run tool/check_integration_api.dart`.

## Step 5: benchmark

Follow the `benchmark` skill, part A: `benchmark/<name>.dart` and its
group in `benchmark/benchmark.dart`. Do NOT regenerate `BENCHMARK.md`.

## Step 6: docs

- README: a row in the matching table under `## 🧬 Supported algorithms`,
  with a class name that exists and the Source column.
- `CHANGELOG.md`: a bullet under ✨ **New** in `# _next_`, as the
  `commit-and-changelog` skill describes. Never create a `# X.Y.Z` heading
  or touch the `pubspec.yaml` version.
- An example in `example/` if the API shape is new, and the guide of its
  family.

## Step 7: gate

Run the `preflight` skill, with its KAT and coverage gates, all green. In
the summary, name the KAT source and each step satisfied or skipped on
purpose.
