# AGENTS.md — cipherlib operating manual

Operating manual for AI coding agents in this repository. When a rule and the
code disagree, trust the code and report the conflict (§6 Flag-1).

## 0. Prime directive

`cipherlib` is pure-Dart cryptography: symmetric ciphers, AEAD and ML-KEM.
**Correctness is proven by spec-sourced known-answer vectors (KATs), never by
round-trips**: a completely wrong keystream still round-trips, because encrypt
and decrypt apply the same XOR. Any change to keystream, counters, state
layout, tags or padding needs a KAT covering the changed path *before* you
call it correct; none → stop (§6 Stop-1).

**Don't be clever.** Duplicated helpers, hand-unrolled loops, "redundant"
copies and asymmetries between similar algorithms are almost all load-bearing;
§4 names the ones you'll want to "fix".

**The VM is the first priority for speed.** A change that makes the VM (AOT
and JIT) faster is wanted even when node (dart2js) or wasm get slower; web
builds must stay correct (node and wasm tests pass), but their speed comes
second. Only web-only code (such as `mlkem/arith_32bit.dart`) is tuned for
the web.

## 1. Orientation

AES in 11 modes; Blowfish and Twofish in ECB/CBC/CTR; ChaCha20, XChaCha20,
Salsa20, XSalsa20, XOR; their Poly1305 AEADs; ML-KEM (FIPS 203). pub.dev
`cipherlib`, GitHub `bitanon/cipherlib`, branch **`main`**.

Family: `convertlib → hashlib → cipherlib`, linked through pub.dev only (never
path deps or `pubspec_overrides.yaml`). Siblings are usually at `../hashlib`
and `../convertlib`. `hashlib` is the only runtime dependency, and cipherlib
must NOT reimplement what it provides: `Poly1305`, `HashDigest` (`.bytes`,
`.hex()`, `.isEqual`), `MACHashBase`, `HashDigestSink`,
`randomBytes`/`randomNumbers`/`fillRandom`, `ByteCollector`, codecs. A bug in
those is a cross-repo issue (§6 Stop-2).

Layout:

- `lib/src/algorithms/`: implementations (`aes_modes/`, `blowfish_modes/`,
  `twofish_modes/`, `mlkem/` with `arith_64bit`/`_32bit` twins,
  `padding.dart`).
- `lib/src/core/`: one concern per file: `checks.dart` (length and dispose
  errors), `converter.dart` (`CipherConverter`, `CipherSink`), `aead.dart`
  (`AEAD`, `AuthenticationException`), `aead_core.dart` (`AEADCore` and
  `AEADMessage`: the checks, the nonce and tag framing, the full-length
  tag check and the single-tag stream sinks every AEAD shares; its part
  `aead_stream.dart` holds the chunked stream of `sealer` and `opener`),
  `block_modes.dart` (the padded block sinks), `poly1305_aead.dart` (the
  Poly1305 AEADs on `AEADCore`), `aes.dart`, `blowfish.dart`,
  `twofish.dart` (GENERATED tables, §4 F4), `kem.dart` (`KEMBase`).
- `lib/src/utils/`: `nonce.dart` (the Nonce helpers) and `wipe.dart`.
- `lib/src/<family>.dart`: one library per family, with parts;
  `lib/src/cipherlib_base.dart` exports each through a `show` list. A new
  symbol is public only once it is in that list; keep `show`/export lists
  alphabetical. The family libraries: `aes.dart`, with
  `algorithms/aes_modes/{cbc,ccm,cfb,ctr,ecb,gcm,gcm_siv,ige,ofb,pcbc,xts}.dart`
  (`core/aes.dart` stays a library of its own, out of the barrel: tests
  and `benchmark/aes_keygen.dart` import `AESCore` from `src`),
  `blowfish.dart`, with `core/blowfish.dart` and
  `algorithms/blowfish_modes/{ecb,cbc,ctr}.dart`; `chacha20.dart`, with
  `algorithms/chacha20.dart` (ChaCha20 and the engine the others share),
  `xchacha20.dart`, `chacha20_poly1305.dart` and `xchacha20_poly1305.dart`;
  `mlkem.dart`, with
  `algorithms/mlkem/{mlkem,kpke,mlkem_core}.dart` (the arith twins stay
  separate libraries for the conditional import, and tests import its `$`
  hooks from `src`); `frodokem.dart`, with
  `algorithms/frodokem/{frodokem,scheme,matrix}.dart` and the twins
  `matrix_64bit.dart` and `matrix_32bit.dart`; `hpke.dart`, with
  `algorithms/hpke/{hpke,dhkem,context,labeled}.dart` (each `HPKEKEM` and
  `HPKEAEAD` value holds its own group or cipher, so that a program links
  only those it names; it reaches the curves through the `$pNNNDhkem`
  hooks of `ec.dart`); `lms.dart`, with
  `algorithms/lms/{lms,lms_core}.dart`, the interface `hash.dart` and the
  twins `sha256_64bit.dart` (its rounds written out by
  `tool/lms_sha256_gen.py`) and `sha256_32bit.dart`, `shake_64bit.dart`
  and `shake_32bit.dart`;
  `xmss.dart`, with `algorithms/xmss/{xmss,xmss_core}.dart`, its own
  `hash.dart` and the same four twins (the rounds of each kind of block
  in `sha256_64bit.dart` written out by `tool/xmss_sha256_gen.py`);
  `salsa20.dart`, with `algorithms/salsa20.dart`
  (Salsa20 and the engine XSalsa20 shares), `xsalsa20.dart` and
  `xsalsa20_poly1305.dart`; `twofish.dart`, with `core/twofish.dart` and
  `algorithms/twofish_modes/{ecb,cbc,ctr}.dart`; and `xor.dart`, with
  `algorithms/xor.dart`.
- `test/` (layout in `.claude/testing-notes.md`; `fixtures/` for bulk
  vectors), `test_integration/` (separate
  package: a consumer app that calls every public API element),
  `benchmark/` (on [microbench](https://bitanon.dev/microbench/), a dev
  dependency), `example/`, `tool/` (table generators, coverage, README sync),
  `guides/` and `screenshots/` (§3.7).
- Never hand-edit: `build/`, `coverage/`, `doc/`, `.dart_tool/`, the generated
  table blocks, `BENCHMARK.md`.

## 2. Commands

```sh
dart pub get
dart format .                      # CI: --output=none --set-exit-if-changed .
dart analyze --fatal-infos         # plain `dart analyze` is not CI parity
dart test -p vm                    # iterate; add a file or -N "pattern"
dart test -p node                  # web-relevant changes; always for mlkem/arith_*bit.dart
dart test -P wasm                  # dart2wasm on Chrome; run it on its own
cd test_integration && dart pub get && dart run main.dart   # public-API smoke test
dart run tool/check_integration_api.dart  # test_integration uses every API element
dart run example/cipherlib_example.dart
sh scripts/coverage.sh             # then: dart run tool/check_coverage.dart
dart run microbench benchmark/<file>.dart      # one benchmark, compiled to native
sh scripts/benchmark.sh            # regenerate BENCHMARK.md + README (§4 F5)
dart run tool/<cipher>_cache_gen.dart          # regenerate tables (stdout)
python tool/<family>_sha256_gen.py <file>      # LMS, XMSS: rewrite the VM SHA-256 kernel, then format
```

Plain `dart test` adds node. Every `scripts/*.sh` has a `.bat` twin; change
both. First coverage run: `sh scripts/globals.sh`. pana runs only in CI,
on pushes and pull requests to main, not in the release run. Tests needing `dart:io` get `@Tags(['vm-only'])`; tests that
need the stable SDK get `@Tags(['stable-only'])` (CI excludes them on 3.0
and beta). Put `@Tags`/`@TestOn` on a `library;` directive.

**Skills** (`.claude/skills/<name>/SKILL.md`; other agents: read the file
before the task):

| Skill | Use when |
| --- | --- |
| `preflight` (shared: [`bitanon-dart:preflight`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/preflight/SKILL.md)) | before declaring any change done or committing: every CI gate, KAT check, coverage |
| `bug-fix` (shared: [`bitanon-dart:bug-fix`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/bug-fix/SKILL.md)) | any bug, wrong output or crash: repro, regression test that fails before, root cause, siblings |
| `testing` (shared: [`bitanon-dart:testing`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/testing/SKILL.md)) | writing or fixing tests, every platform, closing coverage; a new algorithm, a large refactor, an audit or "is this correct?" |
| `security-audit` (shared: [`bitanon-dart:security-audit`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/security-audit/SKILL.md)) | a security review or audit, "is this safe?", or new API that handles keys, nonces, secrets or untrusted input |
| `new-cipher` | adding a cipher, AES mode or AEAD variant: every touch point |
| `benchmark` (shared: [`bitanon-dart:benchmark`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/benchmark/SKILL.md)) | measuring a perf change, adding a benchmark, or regenerating BENCHMARK.md on a reference machine |
| `optimize` (shared: [`bitanon-dart:optimize`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md)) | before optimizing a hot path: measured wins, failures and traps, and the differential-dump proof |
| `release` (shared: [`bitanon-dart:release`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/release/SKILL.md)) | version, CHANGELOG, tag, publish |
| `commit-and-changelog` (shared: [`bitanon-dart:commit-and-changelog`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/commit-and-changelog/SKILL.md)) | a change is done: split it into commits, CHANGELOG entry under `# _next_`, propose the titles |
| `integration` (shared: [`bitanon-dart:integration`](https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/integration/SKILL.md)) | any public API change: call it from `test_integration/`, check API coverage |

Shared skills live in [bitanon/agent-skills](https://github.com/bitanon/agent-skills).
Claude Code loads them as the `bitanon-dart` plugin (enabled in
`.claude/settings.json`; once per clone run
`claude plugin install bitanon-dart@bitanon --scope project`). Other agents
read `plugins/dart/skills/<name>/SKILL.md` there, or in a sibling checkout at
`../agent-skills`. Each shared skill reads this repository's notes in
`.claude/<skill>-notes.md`, such as `.claude/optimize-notes.md`.

## 3. Conventions

### 3.1 Language

SDK floor **3.0** (CI tests it on Linux and Windows): Dart 3.0 features
(records, patterns, `switch` expressions, class modifiers) are allowed;
nothing newer: no extension types (3.3), digit separators (3.6), wildcard `_`
variables (3.7) or null-aware elements (3.8). Keep records and closures out
of hot loops. Lints are `package:lints/recommended` plus extras;
`comment_references` (every `[Symbol]` resolves) and `combinators_ordering`
(alphabetical `show`/`hide`) bite most. Never add
`// ignore:` or weaken a lint; never add a runtime dependency.

### 3.2 Files

Header on every `lib/src/**` file (keep existing years; new files use the
current year):

```dart
// Copyright (c) <year>, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.
```

Algorithm files: header → imports → `const int _mask32 = 0xFFFFFFFF;` and
private helpers (`_rotl32` is duplicated per file on purpose) → the class.

### 3.3 Classes (`lib/src/core/`)

| Situation | Extend/mix | Example |
| --- | --- | --- |
| Stream cipher: keyed object, `encrypt`/`decrypt`, `encryptor()`/`decryptor()` converters, `dispose()` | nothing; each converter's chunked sink extends `CipherSink` | `XOR`, `Salsa20`, `XSalsa20`, `ChaCha20`, `XChaCha20` |
| AEAD: keyed object, the nonce per call, `seal`/`open` | implements `AEAD`; a private class extends `AEADCore` and its `begin` returns an `AEADMessage` (the keystream and the MAC of one message); the Poly1305 ones extend `Poly1305AEAD` with their `Poly1305Layout` and keystream | `XSalsa20Poly1305`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `AESGCM`, `AESCCM`, `AESGCMSIV` |
| Block mode: the IV per call, padding on the mode, a `CipherConverter` (`once: 'IV'` for an IV-bound encryptor) | sinks extend `BlockEncryptSink`/`BlockDecryptSink` (padded) or `CipherSink` (CTR, CFB, OFB, XTS) | `AESECB`, `AESCBC`, `AESPCBC`, `AESIGE`, `AESCTR`, `AESCFB`, `AESOFB`, `AESXTS`, `BlowfishECB`, `BlowfishCBC`, `BlowfishCTR`, `TwofishECB`, `TwofishCBC`, `TwofishCTR` |

- An object holds only its key and the key's schedule: the nonce, IV or
  tweak and the AAD come in each call (§4 C2).
- One engine per mode: its sink runs each chunk in one pass, a 32-bit word
  at a time, and carries to the next chunk only the state the mode needs
  (the partial block, the chain value, the counter). A new mode's `encrypt`
  runs the same engine over the whole message; keep a separate one-shot
  loop only where an A/B shows the engine slower.
- A test that needs an internal imports it from `package:cipherlib/src/`
  (`AESCore`, the ML-KEM `$` hooks, `validateLength`); never add an
  internal to a `show` list for a test.
- Every converter is a `Converter<List<int>, List<int>>` whose lists are
  `Uint8List`s, never `Converter<List<int>, Uint8List>`: a
  `Stream<Uint8List>` does not `pipe` into an `IOSink`
  (`test/regression/converter_output_test.dart` pipes each one inline).
- A public class nothing subclasses is `final` (modifiers are per file, so
  a class extended from another file stays open). Open on purpose:
  `Padding` and `KEMBase`, which users extend, and the internal bases in
  `lib/src/core/` that other files extend.
- Private `const X._(...)` + public `factory X(...)` that validates
  (`validateLength`), converts `List<int>` to `Uint8List` exactly once, and
  throws `ArgumentError.value(v, 'name', 'length must be ...')`.
- Hot state: `Uint32List` aliased via `Uint8List.view(state32.buffer)`; rounds
  hand-unrolled with locals `s0..s15`; C-style loops with pre-declared ints;
  small hot functions carry both `@pragma('vm:prefer-inline')` and
  `@pragma('dart2js:prefer-inline')`. Don't roll loops back up.
- `_name` = file-private; `$name` = package-internal (`AESCore.$encrypt`,
  the ML-KEM hooks): never document or rename them.
- Names: modes are `<Cipher><MODE>` (`AESCBC`, `TwofishCTR`, `AESGCM`).
  AEAD: `<Cipher>Poly1305`, a class
  of its own, with a named factory for a variant
  (`ChaCha20Poly1305.original`). There are no one-shot functions. `name`
  follows the spec string (`"AES/CBC/PKCS7"`, `"ChaCha20/Poly1305"`).

### 3.4 Docs

Class dartdoc cites the spec with a reference link
(`/// This implementation is based on the [RFC-8439][rfc]` + `/// [rfc]: url`).
Factories document a `/// Parameters:` block with exact sizes and defaults;
AES modes carry ASCII data-flow diagrams. The README `## 🧬 Supported
algorithms` tables have a Source column, and every symbol they name must exist
(grep `lib/` first, §4 A1).

### 3.5 Errors (tests assert exact types and messages; never change them)

`ArgumentError` for bad key/nonce/counter/tag sizes and over-limit input;
`RangeError` for an option outside its range (`counterBits`, `sbyte`, GCM's
`nonceSize` and `tagSize`, CCM's `nonceSize`); `AuthenticationException`
for a failed tag, or input shorter than one, in every AEAD; `StateError`
for a disposed cipher, a reused encryptor and invalid AES mode state;
`UnsupportedError` for the `seal` family of an
AEAD whose nonce is too short to pick at random
(`ChaCha20Poly1305.original`, GCM and CCM under 12 bytes), for the
`sealer` and `opener` of `ChaCha20Poly1305.original`, and for
`gcmSiv()` on a 24-byte AES key, which RFC 8452 does not define; never
`throw 'string'`.

### 3.6 Git and release

- **Never commit or push unless the maintainer's current message asks.**
  Earlier approvals don't carry over; otherwise leave the tree dirty and
  propose a commit title.
- Work on `main` in small commits; titles and CHANGELOG entries through the
  `commit-and-changelog` skill (specifics in
  `.claude/commit-and-changelog-notes.md`). Unreleased changes go under
  `# _next_`; never edit a released section. No bot footer in PRs.
- Releases follow the `release` skill: one `Version X.Y.Z` commit, tag
  `vX.Y.Z` == pubspec version, CI publishes. Never run `dart pub publish` or
  bump `version:` unless asked for a release.
- `README.md` embeds `example/*.dart` files after `<!-- file: <path> -->`
  markers and `BENCHMARK.md` up to `<!-- end BENCHMARK.md -->`. Touch one →
  update its embed (`dart run tool/sync_benchmark_readme.dart` for
  BENCHMARK.md).

### 3.7 Docs and screenshots

- `guides/`: user and contributor guides, beginner to advanced, indexed
  by `guides/README.md`; bitanon.dev builds a page from each. `doc/` is
  only dartdoc output. Every guide ends with an "[All guides](README.md) ·
  Next: ..." line in the index's order; the last one ends with
  "[All guides](README.md)". A guide's code is run before it is written
  down, and its outputs are the ones printed. Change a guide in the same
  commit as the API it shows.
- `dartdoc_options.yaml` makes four guides the pages of the API's
  categories (Authenticated encryption, Block ciphers, Stream ciphers, Key
  encapsulation). Every public top-level element ends its doc comment with
  a `{@category ...}` line after an empty `///` line: give a new one the
  category of its family, and update the guide when it changes what the
  guide says.
- `screenshots/`: the images pub.dev shows (`screenshots:` in
  `pubspec.yaml`), captured from real output on a transparent page,
  cropped at the frame and near square: `showcase.png`, the output of
  `example/showcase_example.dart` that the README shows too, and
  `benchmark.png`, rows of BENCHMARK.md's tables. Capture them again when
  that output or BENCHMARK.md changes. pana checks them with the WebP
  tools, which its CI job installs.
- `brand/`: the logo, its small and light-page versions, and `social.png`,
  the preview picture of links to the repository (uploaded by hand in the
  repository settings). `brand/README.md` says which file is for what. The
  README shows `brand/icon.png` by its full URL, since pub.dev needs one,
  and it is the first of the pubspec's `screenshots:`, the thumbnail pub.dev
  shows.

## 4. Traps (named; the rule follows each)

**A. API illusions**

- **A1.** There are no top-level `*Stream` helpers (the README once claimed
  them) and no `stream()` on single bytes. Streaming is
  `stream.transform(cipher.encryptor(nonce: nonce))`. Only GCM and the
  ChaCha AEADs have the single-tag
  `encryptor` and `unverifiedDecryptor`; every AEAD has the chunked
  `sealer` and `opener`, which `ChaCha20Poly1305.original` refuses. Grep
  `lib/` before using or documenting any symbol.
- **A2.** `encrypt` returns ciphertext‖tag, except `XSalsa20Poly1305`,
  which puts the tag first as secretbox does; `seal` puts the nonce in
  front. `encryptDetached` returns the record `(:cipherText, :tag)`.
- **A3.** `ChaCha20Poly1305.original` has an 8-byte nonce, so its `seal`,
  `open`, `sealString` and `openString` throw `UnsupportedError` by design;
  so do GCM and CCM made with a nonce under 12 bytes. Its `sealer` and
  `opener` throw too, as the chunked format has nonces of 12 and 24 bytes
  only; GCM and CCM with a short nonce still have them, since the chunks
  take a 12-byte nonce whatever the object's.
- **A4.** There is no public base class to extend: `CipherConverter`,
  `CipherSink` and `AEADCore` are internal. A user's own cipher is a
  `Converter<List<int>, List<int>>` (`AesCounter128` in
  `test_integration/src/extending.dart`); never document a cipherlib base
  for it.

**B. Wrong output that still round-trips**

- **B1.** ChaCha and Salsa are not layout twins. ChaCha20: counter in state
  word 12, and 13 too when it has 64 bits, then the nonce to word 15; a
  12-byte nonce gets a 32-bit counter (word 16 of the input is 1), 8 and 16
  bytes a 64-bit one; default counter **0** (0.9: 1). Salsa20: nonce in
  words 6–7, counter in 8–9, always 64-bit; default **0**. Never copy
  layout code between them.
- **B2.** HChaCha20 takes state words `[0..3, 12..15]`; HSalsa20 takes
  `[0, 5, 10, 15, 6, 7, 8, 9]`; sigma/tau differ for 16- vs 32-byte keys.
- **B3.** Round-trips cannot catch keystream bugs (§0).
- **B4.** AES endianness is per mode: `$encrypt`/`$decrypt` are big-endian,
  `...LE` variants swap, and `$encryptAt`/`$decryptAt` work little-endian
  in place at a word index. CTR uses `$encrypt` then swaps; GCM and CCM run
  `$encrypt` on a copy of their big-endian counter words: GCM swaps the
  keystream block to little-endian words and keeps GHASH state
  little-endian (pre-swapped), CCM keeps its CBC-MAC state big-endian and
  swaps the message words in; CFB/OFB use `$encryptAt` at word 4 of a
  plain `Uint32List(8)` (the shift register, then the block);
  ECB/CBC/PCBC/IGE/XTS use the `At` pair on a plain `Uint32List(4)`, never
  a view (one mode passing a view made every mode slower on the VM). Keep
  each mode's variant.
- **B5.** GCM: the counter increments only the last 32 bits (word 3 of a
  plain `Uint32List`, `& _mask32`); the length block packs **bit** lengths
  (`<< 3`); the unverified stream decryptor holds back `tagSize` bytes
  (`core/aead_core.dart`). No restructuring without NIST KATs before and
  after. Counter bytes stored through a typed-data view must be masked:
  dart2wasm doesn't truncate (the 0.7.2 bug).
- **B6.** XTS steals ciphertext (messages ≥ 16 bytes): the final partial
  block swaps bytes with the previous one, and decrypt pre-multiplies alpha
  for the second-to-last block only when the last is partial. Any change needs
  partial-block tests (17, 31 bytes, …).
- **B7.** Validation is intentionally non-uniform: ChaCha nonce ∈ {8,12,16},
  XChaCha {24,28,32}, Salsa {8,16}, XSalsa {24,32}; a 16/32-byte nonce forbids
  an explicit counter. Don't unify.
- **B8.** GCM-SIV's POLYVAL runs on the GHASH multiply through RFC 8452
  Appendix A: the hash key is byte-reversed and multiplied by x, and each
  block enters the state reversed (`y[k] ^= swap32(d[3 - k])`). Its
  counter is the first 32 bits, little-endian, and wraps; decrypt starts
  the keystream from the received tag (`AEADMessage.decrypt`). Its tests
  check POLYVAL against a BigInt reference and RFC 8452 Appendix A.
- **B9.** The chunked stream format (`core/aead_stream.dart`, the
  `AEAD.sealer` dartdoc and the README) is frozen: data sealed by one
  release must open in every later one, and any change still round-trips.
  Salt, HKDF info (`cipherlib/stream/v1/` + `AEADCore.streamName`), chunk
  size, the 16-byte tag, and the nonce (zeros, the 4-byte big-endian chunk
  number, the last-chunk flag) change only with a new version string.
  `test/aead_chunked_contract.dart` builds the stream by hand from the
  one-shot `encrypt`; never loosen it.

**C. Buffers and aliasing**

- **C1.** `toUint8List` (convertlib) always copies; `asUint8List` returns a
  `Uint8List` as is, so use it only for bytes read during the call. Where a
  copy matters the code says `.sublist(0)`. Never delete one, never mutate a
  caller's buffer (test: `'does not change the input'` in
  `test/stream_cipher_contract.dart`, which disposes too).
- **C2.** Never keep a nonce, or a key derived from one, on the object.
  The HChaCha20 and HSalsa20 subkeys and a chunked stream's key are made
  for each call or stream from what it was given, and an IV-bound
  encryptor refuses a second message. A cached one = keystream reuse.
- **C3.** A converter writes a new list for each output chunk, never a
  reused buffer; the stream tests keep every chunk before they compare
  (`'chunks of ... give the one-shot output'`).
- **C4.** Fill a new `Uint32List` word by word with `readUint32`, never by
  writing through a local `Uint8List.view` of it: on Dart 3.14.3 a
  `setRange` into such a view crashed the optimizing JIT in allocation
  sinking (`AESXTS._start`, only after the earlier benchmark rows had run).

**D. Constant time and secrets**

- **D1.** Every AEAD's tag check (`AEADCore._sameTag`) reads all
  `tagSize` bytes without breaking, on purpose (`CountingTagReadList` in
  `test/aes_gcm_test.dart` asserts it).
- **D2.** `HashDigest.isEqual` (convertlib's `ByteCollector.isEqual`) scans
  distinct equal-length digests in full. Identity and length checks can
  return early. Dart does not guarantee constant execution time. Recheck
  after a dependency bump. ML-KEM decapsulation keeps its own branch-free
  `_verify`/`_cmov`.
- **D3.** Never log, print or put in an exception any key, nonce, keystream or
  internal state in `lib/`.
- **D4.** Zero what a call made for itself once it ends or fails:
  `AEADMessage.erase()` after `finish` (in a `finally` around a tag
  check), `AEADCore.eraseKey()` on a `streamCore` cipher when its stream
  ends or fails, and a sink's keystream, MAC or mask in `$finish`. Never
  zero what a stream still uses after an error it survives, such as a
  chunk refused for its length: zeroed state would encrypt the next chunk
  with a known keystream. `CipherSink` refuses `add` after `close` for the
  same reason. Round keys, GHASH tables and key states belong to the
  keyed object, and only `dispose()` zeroes them. Keep a wipe only if
  its A/B is neutral. Mark each `erase()` `@pragma('vm:never-inline')`:
  it runs once per message, and inlined it grew `_decrypt` and
  `_openChunk` several times over (one program 57 KB larger).

**E. Sign/verify semantics**

- **E1.** The tag covers the CIPHERTEXT: `encrypt` MACs its output,
  `decrypt` its input, and checks the tag before it releases a byte.
  `unverifiedDecryptor` alone releases first, and throws at close.
  `opener` releases a chunk only once its tag matches and the next byte,
  or the end, shows whether it was the last. CCM and
  GCM-SIV are the exceptions (`AEADCore.macsMessage`): their MAC covers
  the message, so `decrypt` makes the message first, checks, and zeroes it
  on failure.
- **E2.** The Poly1305 length block is `len(aad)` then `len(ct)`, each 8
  bytes little-endian. Frozen unless armed with RFC-8439 §2.8.2 vectors.
- **E3.** Poly1305 feed order: AAD, pad to 16, ciphertext, pad to 16, 16-byte
  LE `len(aad) ‖ len(ct)`, `close()`. Pad only when `(len & 15) != 0`.
  `Poly1305Layout.unpadded` (`ChaCha20Poly1305.original`, libsodium's
  original construction) feeds AAD, its 8-byte length, ciphertext, its
  8-byte length, with no padding. `Poly1305Layout.secretbox`
  (`XSalsa20Poly1305`) differs: the MAC covers the ciphertext alone, the
  one-time key is the first 32 keystream bytes, the message starts at byte
  32, and the tag comes before the ciphertext.

**F. Process and tooling**

- **F1.** Post-3.0 syntax passes locally and fails CI.
- **F2.** Only `dart analyze --fatal-infos` matches CI.
- **F3.** Plain `dart test` runs node; iterate with `-p vm`, `preflight` runs
  node.
- **F4.** Tables under ``// Output from `dart run tool/<cipher>_cache_gen.dart` ``
  are generated: change the generator, re-run, paste.
- **F5.** `BENCHMARK.md` numbers come only from the maintainer's reference
  machines (its last line, `> Measured on ...`, names the one that made
  it); other machines measure, never commit.
- **F6.** `test_integration/` runs only via `dart run main.dart`.
- **F7.** Cross-cutting tests (`test/core/`, `test/compare/`,
  `test/regression/`, `padding_test`) catch "local" changes: always finish
  with the full suite.

## 5. Definition of done

- **Every change:** `preflight` all green; no new dependency, `// ignore:` or
  post-3.0 syntax; headers present; CHANGELOG bullet under `# _next_` if
  user-visible.
- **New algorithm / mode / AEAD:** every step of the `new-cipher` skill.
- **Bug fix:** every step of the `bug-fix` skill (notes in
  `.claude/bug-fix-notes.md`).
- **Performance:** KATs green before and after; one-shot and stream output
  byte-identical; delta measured with the `benchmark` skill; BENCHMARK.md only
  from a reference machine, README re-embedded in the same change.
- **Docs:** every symbol mentioned exists; README embeds match their sources;
  guide snippets run and print what the guide shows; `dart analyze
  --fatal-infos` clean, and `dart doc` with no warnings (§3.7).

## 6. Escalation

**Stop and ask the maintainer:**

- **Stop-1:** keystream/counter/tag/padding change with no covering
  spec-sourced KAT.
- **Stop-2:** the fix belongs in hashlib or convertlib: report file:line, don't
  shim around it here.
- **Stop-3:** security judgment calls (constant time, RNG, nonce reuse,
  defaults, weaker validation): present options, never pick silently.
- **Stop-4:** public API shape (new names, signatures, error types, exports).
- **Stop-5:** version, tag or anything that triggers the release pipeline,
  unless a release was requested.
- **Stop-6:** an existing test looks wrong (e.g. an `isNot(equals(...))`
  that seems backwards).

**Proceed, but flag in the summary:**

- **Flag-1:** code contradicts docs: follow the code, report the drift.
- **Flag-2:** a pre-existing bug outside the task: leave it, report file:line
  and a suggested fix.
- **Flag-3:** an ambiguous convention: pick the closest existing analog and
  name it.

**Never silently:** commit or push, delete tests, loosen assertions, change
error types or messages, reorder MAC input, remove defensive copies, or edit
generated blocks.
