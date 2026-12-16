<h1 align="center">cipherlib</h1>

<p align="center">
  <b>Fast, pure-Dart ciphers, authenticated encryption, and post-quantum key exchange.</b>
</p>

<p align="center">
  AES(11 modes) &middot; Blowfish &middot; Twofish &middot; ChaCha20 &middot; XChaCha20 &middot; Salsa20 &middot; XSalsa20 &middot; Poly1305-AEAD &middot; AES-GCM &middot; AES-CCM &middot; AES-GCM-SIV &middot; ML-KEM &middot; XOR
</p>

<p align="center">
  <a href="https://pub.dev/packages/cipherlib"><img src="https://img.shields.io/pub/v/cipherlib?label=pub" alt="package version"></a>
  <a href="https://dart.dev/guides/whats-new"><img src="https://img.shields.io/badge/dart-%3E%3D%203.0.0-0175C2?logo=dart&amp;logoColor=white" alt="dart support"></a>
  <a href="https://pub.dev/packages/cipherlib/score"><img src="https://img.shields.io/pub/likes/cipherlib?logo=dart" alt="likes"></a>
  <a href="https://pub.dev/packages/cipherlib/score"><img src="https://img.shields.io/pub/points/cipherlib?logo=dart&amp;color=teal" alt="pub points"></a>
  <a href="https://codecov.io/gh/bitanon/cipherlib"><img src="https://codecov.io/gh/bitanon/cipherlib/graph/badge.svg?token=ISIYJ8MNI0" alt="codecov"></a>
  <a href="https://github.com/bitanon/cipherlib/actions/workflows/test.yml"><img src="https://github.com/bitanon/cipherlib/actions/workflows/test.yml/badge.svg" alt="Test"></a>
</p>

<p align="center">
  Docs, guides, benchmarks and API reference: <a href="https://bitanon.dev/cipherlib/"><b>bitanon.dev/cipherlib</b></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/bitanon/cipherlib/main/screenshots/showcase.png" alt="The output of example/showcase_example.dart in a terminal: a message encrypted and decrypted with XChaCha20-Poly1305, and a changed copy rejected; the same message with AES-GCM, AES-GCM-SIV and AES-CBC; 200 KiB sealed and opened in chunks; and a key agreed with ML-KEM-768" width="560">
  <br>
  <sub>The output of <a href="https://github.com/bitanon/cipherlib/blob/main/example/showcase_example.dart"><code>example/showcase_example.dart</code></a>, as printed.</sub>
</p>

A pure-Dart cryptography library: modern stream ciphers, authenticated
encryption, a full AES mode set, and post-quantum cryptography with no
native bindings and a single dependency.

`cipherlib` is the top layer of a three-package family:

<p align="center">
  <a href="https://pub.dev/packages/convertlib"><img src="https://img.shields.io/badge/convertlib-informational?style=for-the-badge&amp;logo=dart" alt="convertlib"></a>
  &rarr;
  <a href="https://pub.dev/packages/hashlib"><img src="https://img.shields.io/badge/hashlib-blue?style=for-the-badge&amp;logo=dart" alt="hashlib"></a>
  &rarr;
  <a href="https://pub.dev/packages/cipherlib"><img src="https://img.shields.io/badge/cipherlib-success?style=for-the-badge&amp;logo=dart" alt="cipherlib"></a>
</p>

It reuses `hashlib` for the SHA-3/SHAKE, Poly1305, and secure-random
primitives it is built on, and that is its only runtime dependency.

## ✨ Highlights

|     | Feature                            | What you get                                                                                                                                     |
| :-: | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| ⚡  | **Fast**                           | Outperforms `PointyCastle` and `cryptography` in nearly every benchmark. See the [benchmark results](#-benchmarks) for comparisons by algorithm. |
| 🛡️  | **Authenticated encryption**       | AES-GCM, AES-CCM, AES-GCM-SIV, and the Poly1305 AEADs of ChaCha20, XChaCha20, and XSalsa20 reject tampered messages with constant-time checks.   |
| 🌍  | **Runs on every Dart platform**    | Pure Dart runs on the VM, on Flutter mobile and desktop, and on the web via dart2js or dart2wasm.                                                |
| ⚛️  | **Post-quantum key establishment** | Establish a shared secret with ML-KEM-512, ML-KEM-768, or ML-KEM-1024, the three parameter sets standardized in FIPS 203.                        |
| 🧱  | **Broad AES coverage**             | Choose from eleven AES modes, including GCM, CCM, and GCM-SIV for authenticated encryption, XTS for storage, and CBC and ECB.                    |
| 🌊  | **One-shot or streaming**          | Encrypt a buffer in one call or pipe a `Stream<List<int>>` through any cipher; `sealer` and `opener` check large data chunk by chunk.            |

## 📦 Install

```yaml
dart pub add cipherlib
```

A single import allows access to every algorithm:

```dart
import 'package:cipherlib/cipherlib.dart';
```

Two optional companions pair well with it: `codecs` for hex and UTF-8
conversion (re-exported from `hashlib`), and `random` for secure keys and
nonces.

```dart
import 'package:cipherlib/codecs.dart'; // toHex, fromHex, toUtf8, fromUtf8
import 'package:cipherlib/random.dart'; // randomBytes
```

Full API reference:
[cipherlib library](https://pub.dev/documentation/cipherlib/latest/cipherlib/cipherlib-library.html).

## ⚡ Quickstart

XChaCha20-Poly1305 is the cipher to start with: it encrypts and authenticates
in one step, decryption fails loudly if the ciphertext or the associated data
bound to it was modified, and its 24-byte nonce is long enough for `seal` to
pick at random for every message.

<!-- file: example/xchacha20_poly1305_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aead = XChaCha20Poly1305(key);
  // a new random 24-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = aead.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = aead.open(sealed, aad: aad);

  print('XChaCha20-Poly1305');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(sealed.sublist(0, aead.nonceSize))}');
  print('aad   : ${fromUtf8(aad)}');
  print('sealed: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
  aead.dispose();
}
```

Every snippet in this README is also a runnable program in the
[example](https://github.com/bitanon/cipherlib/tree/main/example) folder, and
[`example/showcase_example.dart`][showcase-example] prints the tour in the
picture above.

## 📚 Guides

Start with the first three, then pick the task at hand. The
[guide index][guide-index] says what each one covers, and the
[API reference](https://pub.dev/documentation/cipherlib/latest/) groups
every symbol under the same topics.

| Section     | Guides                                                                                                                                                                                     |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Get started | [Getting started][getting-started] · [Choosing a cipher][choosing-a-cipher] · [Authenticated encryption][authenticated-encryption]                                                         |
| How-to      | [Large data and files][large-data] · [Block cipher modes][block-cipher-modes] · [Stream ciphers][stream-ciphers] · [Key encapsulation][key-encapsulation] · [Migrating to 0.10][migrating] |
| Advanced    | [Nonces and limits][nonces-and-limits] · [Secrets in memory][secrets-and-memory] · [The stream format][stream-format] · [Performance and platforms][performance-and-platforms]             |
| Contributor | [Architecture][architecture] · [Contributing][contributing] · [Testing][testing] · [Benchmarking][benchmarking]                                                                            |
| Reference   | [Vocabulary][vocabulary]                                                                                                                                                                   |

[showcase-example]: https://github.com/bitanon/cipherlib/blob/main/example/showcase_example.dart
[guide-index]: https://github.com/bitanon/cipherlib/blob/main/guides/README.md
[getting-started]: https://github.com/bitanon/cipherlib/blob/main/guides/getting-started.md
[choosing-a-cipher]: https://github.com/bitanon/cipherlib/blob/main/guides/choosing-a-cipher.md
[authenticated-encryption]: https://github.com/bitanon/cipherlib/blob/main/guides/authenticated-encryption.md
[large-data]: https://github.com/bitanon/cipherlib/blob/main/guides/large-data.md
[block-cipher-modes]: https://github.com/bitanon/cipherlib/blob/main/guides/block-cipher-modes.md
[stream-ciphers]: https://github.com/bitanon/cipherlib/blob/main/guides/stream-ciphers.md
[key-encapsulation]: https://github.com/bitanon/cipherlib/blob/main/guides/key-encapsulation.md
[migrating]: https://github.com/bitanon/cipherlib/blob/main/guides/migrating-to-0.10.md
[nonces-and-limits]: https://github.com/bitanon/cipherlib/blob/main/guides/nonces-and-limits.md
[secrets-and-memory]: https://github.com/bitanon/cipherlib/blob/main/guides/secrets-and-memory.md
[stream-format]: https://github.com/bitanon/cipherlib/blob/main/guides/stream-format.md
[performance-and-platforms]: https://github.com/bitanon/cipherlib/blob/main/guides/performance-and-platforms.md
[architecture]: https://github.com/bitanon/cipherlib/blob/main/guides/architecture.md
[contributing]: https://github.com/bitanon/cipherlib/blob/main/guides/contributing.md
[testing]: https://github.com/bitanon/cipherlib/blob/main/guides/testing.md
[benchmarking]: https://github.com/bitanon/cipherlib/blob/main/guides/benchmarking.md
[vocabulary]: https://github.com/bitanon/cipherlib/blob/main/guides/vocabulary.md

## 🧬 Supported algorithms

### 🧱 Block ciphers

| Algorithm | Public class and methods |    Source     |
| --------- | ------------------------ | :-----------: |
| AES       | `AES`                    | NIST.FIPS.197 |
| Blowfish  | `Blowfish`               | Blowfish-1993 |
| Twofish   | `Twofish`                | Twofish-1998  |

AES supports 11 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter
- `GCM` - Galois/Counter Mode _(authenticated)_
- `CCM` - Counter with CBC-MAC _(authenticated)_
- `GCM-SIV` - Galois/Counter Mode with a synthetic IV _(authenticated)_
- `CFB` - Cipher Feedback
- `OFB` - Output Feedback
- `IGE` - Infinite Garble Extension
- `PCBC` - Propagating Cipher Block Chaining
- `XTS` - XEX Tweakable Block Cipher with Ciphertext Stealing

Blowfish and Twofish support 3 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter

### 🌊 Stream ciphers

| Algorithm | Public class and methods |    Source    |
| --------- | ------------------------ | :----------: |
| XOR       | `XOR`                    |  Wikipedia   |
| ChaCha20  | `ChaCha20`               |   RFC-8439   |
| XChaCha20 | `XChaCha20`              |  libsodium   |
| Salsa20   | `Salsa20`                | Snuffle-2005 |
| XSalsa20  | `XSalsa20`               |  libsodium   |

### 🛡️ Authenticated encryption (AEAD)

| Algorithm          | Public class and methods |  Source   |
| ------------------ | ------------------------ | :-------: |
| ChaCha20/Poly1305  | `ChaCha20Poly1305`       | RFC-8439  |
| XChaCha20/Poly1305 | `XChaCha20Poly1305`      | libsodium |
| XSalsa20/Poly1305  | `XSalsa20Poly1305`       | libsodium |

AES adds authenticated encryption through its `GCM`, `CCM` and `GCM-SIV`
(RFC-8452) modes. `GCM-SIV` is for keys whose nonces might repeat: a
repeated nonce reveals only whether two messages, with their additional
data, are the same. It takes a 16- or 32-byte key.
`XSalsa20Poly1305` is NaCl's `crypto_secretbox`, byte for byte: the tag
comes before the ciphertext, and it takes no additional data.
`ChaCha20Poly1305.original` is libsodium's original construction, with an
8-byte nonce. That nonce is too short to pick at random, so it has no `seal`
or `open`: pass a nonce to `encrypt` and `decrypt`.

### ⚛️ Post-Quantum Cryptography

| Algorithm | Public class and methods |    Source     |
| --------- | ------------------------ | :-----------: |
| ML-KEM    | `MLKEM`                  | NIST.FIPS.203 |

`MLKEM.kem512()`, `MLKEM.kem768()`, and `MLKEM.kem1024()` provide key
generation, encapsulation, and decapsulation, with optional deterministic key
generation from a 64-byte seed.

## 🔐 Security notes

- **Never reuse a `(key, nonce)` pair.** Two messages under one key and
  nonce give away both messages in the stream ciphers, AES-CTR, AES-GCM,
  AES-CCM and the Poly1305 AEADs. With AES-GCM anyone can then forge tags
  under the key, and with the Poly1305 AEADs under that nonce. `seal` picks
  a random nonce for every message: a 24-byte one, as in
  XChaCha20-Poly1305, is safe for any practical number of messages, and a
  12-byte one for about 2^32 under one key. AES-GCM-SIV is the exception:
  under a repeated nonce it reveals only whether two messages are the same.
  See [Nonces and limits][nonces-and-limits].
- **Never share a key between a raw cipher and its AEAD.** Under one nonce,
  raw ChaCha20, XChaCha20 or XSalsa20 gives out the AEAD's one-time
  Poly1305 key and the keystream of its message.
- **The block modes have no tag.** A change to an ECB, CBC, CTR, CFB, OFB,
  PCBC, IGE or XTS ciphertext goes unnoticed, and CBC is a padding oracle
  wherever an application shows its padding errors. Use an AEAD for new
  data.
- **AES is not constant-time.** The pure-Dart AES uses table lookups, as do
  GHASH, POLYVAL, Blowfish and Twofish, and they are not guaranteed to run
  in constant time. ChaCha20 and Salsa20 use none. Weigh the deployment
  environment before using them where cache-timing side channels matter.
- **ML-KEM timing.** The implementation follows the constant-time structure of
  the reference implementation, but Dart runtimes (JIT, AOT, dart2js) cannot
  guarantee constant-time execution. Consider the deployment environment before
  using ML-KEM in side-channel-sensitive settings.
- **Keys in memory.** Every cipher keeps a copy of its key until
  `dispose()` zeroes it, and each call zeroes what it made for itself. The
  garbage collector may still leave copies, and a `String` cannot be
  zeroed. See [Secrets in memory][secrets-and-memory].
- **A decrypted stream is whole only at its end.** The output of `opener`
  is whole only once the stream ends without an exception.
  `unverifiedDecryptor` gives out bytes before it checks the tag: use none
  of them until it ends without an exception.

## 🍳 Recipes

### AES-256-GCM

The choice where a standard or the other side requires AES. `seal` picks a
random 12-byte nonce, which may repeat after about 2^32 messages under one
key, and a repeated nonce in GCM also lets anyone forge tags under that key.

<!-- file: example/aes_gcm_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32); // AES-256
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aes = AES(key);
  final gcm = aes.gcm();
  // a new random 12-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = gcm.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = gcm.open(sealed, aad: aad);

  print('AES-256-GCM');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(sealed.sublist(0, gcm.nonceSize))}');
  print('aad   : ${fromUtf8(aad)}');
  print('sealed: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
  aes.dispose();
}
```

### ChaCha20-Poly1305

A fast software AEAD, well suited to mobile and network protocols. `seal`
picks the nonce and puts it in front of the ciphertext and the tag; `open`
checks the tag before it returns a byte, and a mismatch throws
`AuthenticationException`. When a protocol fixes the nonce, pass it to
`encrypt` and `decrypt`.

<!-- file: example/chacha20_poly1305_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final aead = ChaCha20Poly1305(randomBytes(32));
  final aad = toUtf8('content-type=application/json');
  final message = toUtf8('{"event":"payment.settled","id":42}');

  // seal picks a random 12-byte nonce and returns nonce, ciphertext and tag;
  // open checks the tag before it returns any byte.
  final box = aead.seal(message, aad: aad);
  final opened = aead.open(box, aad: aad);

  // When a protocol fixes the nonce, pass it to encrypt and decrypt.
  final nonce = randomBytes(12);
  final cipher = aead.encrypt(message, nonce: nonce, aad: aad);
  final plain = aead.decrypt(cipher, nonce: nonce, aad: aad);

  print('ChaCha20-Poly1305');
  print('sealed: ${toHex(box)}');
  print('opened: ${fromUtf8(opened)}');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(plain)}');
  aead.dispose();
}
```

### XChaCha20 (extended nonce)

XChaCha20 widens the nonce to 24 bytes, so a random nonce per message is safe
without tracking a counter. `XChaCha20Poly1305`, in the Quickstart, is the
authenticated variant.

<!-- file: example/xchacha20_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final nonce = randomBytes(24); // Extended nonce
  final plain = toUtf8('XChaCha20 extended nonce payload');

  final xchacha = XChaCha20(key);
  final cipher = xchacha.encrypt(plain, nonce: nonce);
  final opened = xchacha.decrypt(cipher, nonce: nonce);

  print('XChaCha20');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(opened)}');
  xchacha.dispose();
}
```

### AES-CBC with PKCS#7 padding

For interoperability with systems that expect classic block modes. `AES(key)`
schedules the key once, and `cbc()` adds and strips PKCS#7 padding unless
another `padding:` is given. The IV goes in each call, and
`encryptString`/`decryptString` handle the UTF-8 conversion.

<!-- file: example/aes_cbc_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final iv = randomBytes(16); // a new IV for every message
  final plain = 'Confidential invoice payload';

  // PKCS7 is the default padding for block modes like CBC.
  final cbc = AES(key).cbc();
  final cipher = cbc.encryptString(plain, iv: iv);
  final opened = cbc.decryptString(cipher, iv: iv);

  print('AES-256-CBC + PKCS7');
  print('key   : ${toHex(key)}');
  print('iv    : ${toHex(iv)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : $opened');
}
```

### Streaming large data

Every `encryptor` and `decryptor` is a `Converter<List<int>, List<int>>` whose
lists are `Uint8List`s, so a `Stream<List<int>>` can be piped through
`stream.transform(...)`, and on into a file's `openWrite()`, chunk by chunk
without buffering the whole message in memory. Each input chunk gives one
output chunk:

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final chacha = ChaCha20(randomBytes(32));
  final nonce = randomBytes(12);

  final plainChunks = Stream<List<int>>.fromIterable([
    toUtf8('a streamed '),
    toUtf8('message'),
  ]);

  final encrypted = plainChunks.transform(chacha.encryptor(nonce: nonce));
  await for (final chunk in encrypted) {
    print(toHex(chunk));
  }
  chacha.dispose();
}
```

### Large files, checked chunk by chunk

An AEAD's single tag can be checked only at the end of the message, so a
stream decrypted that way gives out bytes before it knows they are genuine.
Every AEAD's `sealer` and `opener` split the data into chunks of 64 KiB, each
with its own tag: the opener gives out a chunk only once its tag matches,
holds at most one chunk in memory, and throws `AuthenticationException` if a
chunk was changed, moved, added or taken away, or the stream ends early. To
seal a file: `await file.openRead().transform(gcm.sealer()).pipe(out.openWrite())`.

<!-- file: example/sealer_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final aes = AES(randomBytes(32));
  final gcm = aes.gcm();
  final aad = toUtf8('backup-2026-12.tar');

  // 200 KiB in pieces of 64 KiB, as File.openRead gives them
  final data = randomBytes(200 * 1024);
  final pieces = [
    for (int i = 0; i < data.length; i += 65536)
      data.sublist(i, i + 65536 < data.length ? i + 65536 : data.length),
  ];

  // Each chunk of 64 KiB is sealed on its own, under a key derived for this
  // stream from a new random salt.
  final sealed = await Stream<List<int>>.fromIterable(pieces)
      .transform(gcm.sealer(aad: aad))
      .expand((chunk) => chunk)
      .toList();

  // The opener gives out a chunk only once its tag matches.
  final opened = await Stream<List<int>>.value(sealed)
      .transform(gcm.opener(aad: aad))
      .expand((chunk) => chunk)
      .toList();

  print('AES-256-GCM sealer and opener');
  print('message: ${data.length} bytes');
  print('sealed : ${sealed.length} bytes (16 salt, 4 tags of 16)');
  print('opened : ${toHex(opened) == toHex(data)}');

  // A stream cut at a chunk boundary does not open.
  try {
    gcm.opener(aad: aad).convert(sealed.sublist(0, 16 + 65536 + 16));
    print('cut    : opened (unexpected)');
  } on AuthenticationException {
    print('cut    : rejected');
  }
  aes.dispose();
}
```

The format, version 1, is cipherlib's own, and the same for every AEAD
except `ChaCha20Poly1305.original`, which has no `sealer` or `opener`:

- a random 16-byte salt;
- then the data in chunks of 64 KiB, the last one 64 KiB or shorter, and
  empty only when the whole data is empty. Each chunk is what the AEAD's
  `encrypt` gives, with a 16-byte tag whatever `tagSize` the object has,
  under:
  - the stream key: HKDF-SHA256 of the object's key, with the salt and the
    info `cipherlib/stream/v1/` followed by the AEAD's name (`AES-GCM`,
    `AES-CCM`, `AES-GCM-SIV`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305` or
    `XSalsa20-Poly1305`), as long as the object's key;
  - a nonce of 12 bytes, or 24 for `XChaCha20Poly1305` and
    `XSalsa20Poly1305`, whatever `nonceSize` the object has: zeros, then
    the chunk's number from 0 in 4 bytes, big-endian, then a byte that is 1
    for the last chunk and 0 for the others;
  - the additional data, the same for every chunk.

A stream holds at most 2^32 chunks, 256 TiB. The salt makes a new key for
every stream, so the chunk nonces never repeat under one key.

### Detecting tampering

Authenticated ciphers reject modified input instead of returning garbage:
flipping a single bit of the tag makes decryption throw an
`AuthenticationException`.

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final aead = XChaCha20Poly1305(randomBytes(32));
  final sealed = aead.seal(toUtf8('integrity protected'));

  // Flip one bit of the tag, the last 16 bytes, to simulate tampering.
  sealed[sealed.length - 1] ^= 0x01;

  try {
    aead.open(sealed);
    print('accepted (unexpected)');
  } on AuthenticationException catch (e) {
    print('rejected: ${e.message}');
  }
  aead.dispose();
}
```

### Post-quantum key exchange (ML-KEM)

Two parties agree on a shared secret that stays safe even against an attacker
with a quantum computer. Alice publishes her encapsulation key; Bob derives a
shared secret and a ciphertext from it; Alice recovers the same secret from the
ciphertext.

<!-- file: example/mlkem_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

void main() {
  final kem = MLKEM.kem768();

  // Alice generates a key pair and publishes the encapsulation key
  final alice = kem.keygen();

  // Bob encapsulates a shared secret with Alice's public key and
  // transmits the ciphertext back to Alice
  final bob = kem.encaps(alice.encapsulationKey);

  // Alice recovers the same shared secret from the ciphertext
  final shared = kem.decaps(alice.decapsulationKey, bob.cipherText);

  print(kem.name);
  print('bob   : ${bob.sharedSecret.hex()}');
  print('alice : ${shared.hex()}');
  print('match : ${shared.isEqual(bob.sharedSecret)}');

  // A key pair can be stored as its 64-byte seed and re-derived later
  final seed = List.generate(64, (i) => i);
  final first = kem.keygen(seed: seed);
  final again = kem.keygen(seed: seed);
  final isSeeded =
      toHex(first.encapsulationKey) == toHex(again.encapsulationKey);
  print('seeded: $isSeeded');
}
```

The shared secret is a `HashDigest`; compare it with `isEqual` (constant-time)
rather than `==`, and derive symmetric keys from it with a KDF. A tampered
ciphertext does not throw: ML-KEM performs _implicit rejection_ and returns a
deterministic but unrelated secret, so the two sides fail to agree.

<!-- file: BENCHMARK.md -->

## 🚀 Benchmarks

### Libraries

- **Cipherlib** : https://pub.dev/packages/cipherlib
- **PointyCastle** : https://pub.dev/packages/pointycastle
- **Cryptography** : https://pub.dev/packages/cryptography
- **PQCrypto** : https://pub.dev/packages/pqcrypto

### Stream Ciphers

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XOR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>17.55 Gbps</b> ±5.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.19 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.34 Gbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.38 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.43 Gbps</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>756 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>255 Mbps ±1.2% &#128315;9.33x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>256 Mbps ±2.3% &#128315;9.51x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>93.73 Mbps ±2.7% &#128315;8.06x</small></td>
  </tr>
  <tr>
    <td>Salsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.69 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.54 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>296 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.43 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.32 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>483 Mbps</b> ±3.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.66 Gbps</b> ±4.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>243 Mbps</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.46 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.41 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>588 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>716 Mbps ±0.6% &#128315;3.43x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>629 Mbps ±2.4% &#128315;3.83x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>123 Mbps ±1.9% &#128315;4.77x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>344 Mbps ±0.6% &#128315;7.15x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>326 Mbps ±2.4% &#128315;7.37x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>105 Mbps ±2% &#128315;5.59x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.78 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.59 Gbps</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>263 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>304 Mbps ±1.2% &#128315;5.86x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>260 Mbps ±4% &#128315;6.12x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>60.82 Mbps ±3.1% &#128315;4.32x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>239 Mbps ±1.4% &#128315;7.46x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>221 Mbps ±2.2% &#128315;7.21x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>50.5 Mbps ±2.5% &#128315;5.21x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.42 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.3 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>432 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>712 Mbps ±0.8% &#128315;3.39x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>605 Mbps ±2.3% &#128315;3.8x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>99.89 Mbps ±3.2% &#128315;4.33x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.77 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.56 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>229 Mbps</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>304 Mbps ±0.8% &#128315;5.81x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>256 Mbps ±3% &#128315;6.09x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>49.58 Mbps ±2.7% &#128315;4.61x</small></td>
  </tr>
</tbody>
</table>

### AES

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.34 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.25 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>281 Mbps</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>1.24 Gbps ±1.1% &#128315;1.08x</small></td>
    <td><code>████████████░░░░</code> <br> <small>934 Mbps ±2.3% &#128315;1.34x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>102 Mbps ±1.8% &#128315;2.77x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>173 Mbps ±6% &#128315;7.73x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>157 Mbps ±2.5% &#128315;7.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.43 Mbps ±2.9% &#128315;8.67x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.11 Gbps</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>249 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████████████████</code> <br> <small>1.08 Gbps ±1% &#128315;1.02x</small></td>
    <td><code>█████████████░░░</code> <br> <small>823 Mbps ±3% &#128315;1.25x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>92.36 Mbps ±2.1% &#128315;2.7x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>154 Mbps ±1.5% &#128315;7.18x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>138 Mbps ±2.5% &#128315;7.44x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>29.34 Mbps ±2.7% &#128315;8.5x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>992 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>914 Mbps</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>221 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>951 Mbps ±1.8% &#128315;1.04x</small></td>
    <td><code>█████████████░░░</code> <br> <small>734 Mbps ±2.6% &#128315;1.25x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>86.17 Mbps ±2.8% &#128315;2.57x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>137 Mbps ±1.6% &#128315;7.24x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>123 Mbps ±2.4% &#128315;7.44x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>26.98 Mbps ±2.7% &#128315;8.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>426 Mbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>403 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>160 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>85.19 Mbps ±1.4% &#128315;5x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>76.66 Mbps ±2.5% &#128315;5.25x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.35 Mbps ±1.8% &#128315;9.77x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>370 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>351 Mbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>144 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>74.66 Mbps ±1.4% &#128315;4.95x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>66.99 Mbps ±2.6% &#128315;5.23x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>14.82 Mbps ±2.4% &#128315;9.7x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>345 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>131 Mbps</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>66.42 Mbps ±1.2% &#128315;5.19x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>59.96 Mbps ±2.8% &#128315;5.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>13.34 Mbps ±2.2% &#128315;9.82x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>595 Mbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>584 Mbps</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>375 Mbps</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>928 Kbps ±11.6% &#128315;640.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>83.64 Mbps ±3.5% &#128315;6.98x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>38.6 Mbps ±4% &#128315;9.72x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>498 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>492 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>342 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>910 Kbps ±8.1% &#128315;547.4x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>73.76 Mbps ±2.9% &#128315;6.67x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>35.54 Mbps ±3.3% &#128315;9.62x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>451 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 Mbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>302 Mbps</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>918 Kbps ±6.9% &#128315;491.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>65.81 Mbps ±2.9% &#128315;6.82x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.08 Mbps ±2.7% &#128315;9.13x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.41 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.38 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>528 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>531 Mbps ±0.4% &#128315;2.66x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>438 Mbps ±2.3% &#128315;3.15x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>67.48 Mbps ±2.1% &#128315;7.82x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>166 Mbps ±1.8% &#128315;8.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>159 Mbps ±2% &#128315;8.69x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>60.32 Mbps ±2.5% &#128315;8.75x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.15 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.09 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>480 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>502 Mbps ±0.2% &#128315;2.29x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>415 Mbps ±1.9% &#128315;2.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>65.54 Mbps ±1.7% &#128315;7.33x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>146 Mbps ±1.5% &#128315;7.86x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>139 Mbps ±2% &#128315;7.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>55.29 Mbps ±2.4% &#128315;8.69x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>982 Mbps</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>418 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>475 Mbps ±0.2% &#128315;2.17x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>395 Mbps ±2.1% &#128315;2.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>63.05 Mbps ±2.4% &#128315;6.63x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>131 Mbps ±1.7% &#128315;7.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>125 Mbps ±2% &#128315;7.85x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>51.38 Mbps ±2.2% &#128315;8.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.35 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.27 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>302 Mbps</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>192 Mbps ±0.7% &#128315;7.04x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>171 Mbps ±2.2% &#128315;7.45x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>34.27 Mbps ±2.2% &#128315;8.82x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.12 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.04 Gbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>266 Mbps</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>166 Mbps ±1.6% &#128315;6.77x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>148 Mbps ±2.3% &#128315;7.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.79 Mbps ±2.5% &#128315;8.64x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.01 Gbps</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>923 Mbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>240 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>146 Mbps ±1.5% &#128315;6.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>131 Mbps ±2.2% &#128315;7.07x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>28.11 Mbps ±2.4% &#128315;8.53x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>682 Mbps</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>596 Mbps</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>150 Mbps ±0.2% &#128315;4.56x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>240 Mbps ±2% &#128315;2.48x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>61.87 Mbps ±2.7% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.63 Mbps ±0.9% &#128315;58.63x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.32 Mbps ±0.4% &#128315;52.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>8.26 Mbps ±2.3% &#128315;17.3x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>617 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>527 Mbps</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>133 Mbps</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>147 Mbps ±0.3% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>230 Mbps ±1.5% &#128315;2.29x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>58.7 Mbps ±3.1% &#128315;2.27x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.54 Mbps ±0.3% &#128315;53.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.17 Mbps ±0.4% &#128315;47.22x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>8.01 Mbps ±2.6% &#128315;16.67x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>577 Mbps</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>503 Mbps</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>146 Mbps ±0.2% &#128315;3.94x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>223 Mbps ±2.8% &#128315;2.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>55.74 Mbps ±2.4% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.41 Mbps ±0.4% &#128315;50.57x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.08 Mbps ±0.8% &#128315;45.43x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.85 Mbps ±2% &#128315;15.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.32 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.25 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>312 Mbps</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>159 Mbps ±1.1% &#128315;8.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>143 Mbps ±1.9% &#128315;8.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.46 Mbps ±2.7% &#128315;9.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.09 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>268 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>141 Mbps ±1.1% &#128315;7.75x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>127 Mbps ±2.2% &#128315;7.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>28.26 Mbps ±3% &#128315;9.49x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>977 Mbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>909 Mbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>242 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>126 Mbps ±1.7% &#128315;7.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>114 Mbps ±2.1% &#128315;8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>26.25 Mbps ±2.7% &#128315;9.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>611 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>600 Mbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>403 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>91.76 Mbps ±1.4% &#128315;6.66x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>88.56 Mbps ±2.4% &#128315;6.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>39.43 Mbps ±2.4% &#128315;10.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>504 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>494 Mbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>331 Mbps</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>79.52 Mbps ±2.3% &#128315;6.33x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>77.37 Mbps ±2% &#128315;6.38x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>36.17 Mbps ±2.3% &#128315;9.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>456 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>452 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>295 Mbps</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>70.55 Mbps ±1.7% &#128315;6.46x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>68.52 Mbps ±1.8% &#128315;6.6x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.5 Mbps ±2.4% &#128315;8.79x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.33 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.28 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>330 Mbps</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.1 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>287 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>987 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>918 Mbps</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>251 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.35 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.23 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>286 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>993 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>897 Mbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>222 Mbps</b> ±2.6% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Blowfish & Twofish

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>744 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.68 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>438 Kbps ±9.1% &#128315;3399.96x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>313 Mbps ±1.1% &#128315;2.38x</small></td>
    <td><code>██████████████░░</code> <br> <small>36.14 Mbps ±1.2% &#128315;1.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.5 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>639 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.95 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>437 Kbps ±9.5% &#128315;3425.46x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>293 Mbps ±0.8% &#128315;2.19x</small></td>
    <td><code>██████████████░░</code> <br> <small>29.35 Mbps ±1.4% &#128315;1.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>570 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.42 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>437 Kbps ±9.7% &#128315;3414.27x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>275 Mbps ±1% &#128315;2.07x</small></td>
    <td><code>██████████████░░</code> <br> <small>24.63 Mbps ±2% &#128315;1.11x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.47 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>736 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.37 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 Kbps ±13.4% &#128315;1592.87x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>291 Mbps ±1.2% &#128315;2.53x</small></td>
    <td><code>█████████████░░░</code> <br> <small>34.76 Mbps ±0.9% &#128315;1.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>634 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.69 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>924 Kbps ±13.2% &#128315;1598.19x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>274 Mbps ±2.4% &#128315;2.31x</small></td>
    <td><code>██████████████░░</code> <br> <small>28.38 Mbps ±2.9% &#128315;1.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>565 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.26 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>932 Kbps ±12.2% &#128315;1586.27x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>260 Mbps ±1.7% &#128315;2.17x</small></td>
    <td><code>██████████████░░</code> <br> <small>23.9 Mbps ±2.2% &#128315;1.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>723 Mbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.51 Mbps</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.9% &#128315;4.22x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>276 Mbps ±3.2% &#128315;2.62x</small></td>
    <td><code>█████████████░░░</code> <br> <small>34.41 Mbps ±1.6% &#128315;1.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>630 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.09 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.5% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>262 Mbps ±2.7% &#128315;2.41x</small></td>
    <td><code>██████████████░░</code> <br> <small>28.35 Mbps ±1.9% &#128315;1.17x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>562 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.45 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.8% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>249 Mbps ±2.5% &#128315;2.26x</small></td>
    <td><code>██████████████░░</code> <br> <small>23.87 Mbps ±1.9% &#128315;1.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.17 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.4 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>465 Kbps ±12.5% &#128315;2511.56x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.43 Mbps ±2.3% &#128315;1.82x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.62 Mbps ±2.3% &#128315;1.68x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>464 Kbps ±12% &#128315;2510.82x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.37 Mbps ±2.5% &#128315;1.81x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.3% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.17 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.36 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>463 Kbps ±13% &#128315;2535.19x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.52 Mbps ±2.3% &#128315;1.81x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.3% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>920 Kbps ±13% &#128315;1259.98x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.31 Mbps ±2.1% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.2% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.39 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 Kbps ±13% &#128315;1251.25x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.18 Mbps ±2.4% &#128315;1.88x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>908 Kbps ±10.6% &#128315;1273.22x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.51 Mbps ±2% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.1% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>127 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>344 Mbps ±1.9% &#128315;3.53x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.08 Mbps ±1.7% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.6% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.39 Mbps</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>343 Mbps ±1.1% &#128315;3.54x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.24 Mbps ±2.2% &#128315;1.85x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.38 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>345 Mbps ±1.4% &#128315;3.53x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.04 Mbps ±2.1% &#128315;1.85x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
</tbody>
</table>

### Key Encapsulation

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Encapsulation</th>
    <th>Decapsulation</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">ML-KEM-512</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>29.2K ops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.94K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.67K ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.31K ops/s ±0.2% &#128315;8.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.04K ops/s ±1.4% &#128315;8.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.41K ops/s ±1.5% &#128315;8.16x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>18.42K ops/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.05K ops/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.02K ops/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.94K ops/s ±0.9% &#128315;9.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.78K ops/s ±0.5% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.46K ops/s ±1.3% &#128315;8.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>12.05K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.96K ops/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.21K ops/s ±0.4% &#128315;9.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.13K ops/s ±0.7% &#128315;9.55x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>959.82 ops/s ±0.6% &#128315;9.34x</small></td>
  </tr>
</tbody>
</table>

> Measured on AMD Ryzen 7 5800X 8-Core Processor, 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.3 (stable) (Tue Dec 8 00:01:08 2026 -0800) on "windows_x64", AOT

<!-- end BENCHMARK.md -->

## 📄 License

BSD 3-Clause License. See the [LICENSE](LICENSE) file for details. Issues and
contributions are welcome at
[github.com/bitanon/cipherlib](https://github.com/bitanon/cipherlib).
