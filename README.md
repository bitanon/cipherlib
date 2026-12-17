<h1 align="center">cipherlib</h1>

<p align="center">
  <b>Fast, pure-Dart ciphers, authenticated encryption, and post-quantum key exchange.</b>
</p>

<p align="center">
  AES(14 modes) &middot; Blowfish &middot; Twofish &middot; ChaCha20 &middot; XChaCha20 &middot; Salsa20 &middot; XSalsa20 &middot; Poly1305-AEAD &middot; AES-GCM &middot; AES-CCM &middot; AES-GCM-SIV &middot; AES-SIV &middot; AES-KW &middot; AES-CMAC &middot; ML-KEM (Kyber) &middot; X-Wing &middot; X25519 &middot; XOR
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
encryption, a full AES mode set, X25519 key agreement, and post-quantum
key exchange with ML-KEM and the hybrid X-Wing, with no native bindings
and a single dependency.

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

|     | Feature                            | What you get                                                                                                                                                                          |
| :-: | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ⚡  | **Fast**                           | Outperforms `PointyCastle` and `cryptography` in nearly every benchmark. See the [benchmark results](#-benchmarks) for comparisons by algorithm.                                      |
| 🛡️  | **Authenticated encryption**       | AES-GCM, AES-CCM, AES-GCM-SIV, AES-SIV, and the Poly1305 AEADs of ChaCha20, XChaCha20, and XSalsa20 reject tampered messages with constant-time checks.                               |
| 🌍  | **Runs on every Dart platform**    | Pure Dart runs on the VM, on Flutter mobile and desktop, and on the web via dart2js or dart2wasm.                                                                                     |
| ⚛️  | **Post-quantum key establishment** | Establish a shared secret with ML-KEM-512, ML-KEM-768, or ML-KEM-1024 (Kyber), the three parameter sets standardized in FIPS 203, or with X-Wing, which pairs ML-KEM-768 with X25519. |
| 🧱  | **Broad AES coverage**             | Choose from fourteen AES modes, including GCM, CCM, GCM-SIV, and SIV for authenticated encryption, KW and KWP for wrapping keys, XTS for storage, and CBC and ECB, plus CMAC tags.    |
| 🌊  | **One-shot or streaming**          | Encrypt a buffer in one call or pipe a `Stream<List<int>>` through any cipher; `sealer` and `opener` check large data chunk by chunk.                                                 |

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

## 🧬 Supported algorithms

### 🧱 Block ciphers

| Algorithm | Also known as | Public class and methods |          Source           |
| --------- | ------------- | ------------------------ | :-----------------------: |
| AES       | Rijndael      | `AES`                    | [NIST.FIPS.197][fips197]  |
| Blowfish  |               | `Blowfish`               | [Blowfish-1993][blowfish] |
| Twofish   |               | `Twofish`                |  [Twofish-1998][twofish]  |

AES supports 14 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter, also called SIC (Segmented Integer Counter)
- `GCM` - Galois/Counter Mode _(authenticated)_
- `CCM` - Counter with CBC-MAC _(authenticated)_
- `GCM-SIV` - Galois/Counter Mode with a synthetic IV _(authenticated)_
- `SIV` - Synthetic Initialization Vector, also called SIV-AES, AES-SIV-CMAC
  or deterministic AEAD, [RFC-5297][rfc5297] _(authenticated)_
- `KW` - Key Wrap, [RFC-3394][rfc3394] _(authenticated)_
- `KWP` - Key Wrap with Padding, [RFC-5649][rfc5649] _(authenticated)_
- `CFB` - Cipher Feedback
- `OFB` - Output Feedback
- `IGE` - Infinite Garble Extension
- `PCBC` - Propagating Cipher Block Chaining
- `XTS` - XEX Tweakable Block Cipher with Ciphertext Stealing (XTS-AES,
  [IEEE 1619][ieee1619])

AES also makes `CMAC` tags, also called OMAC1, [RFC-4493][rfc4493]: a
message authentication code that encrypts nothing, under
[Message authentication](#-message-authentication-mac) below.

Blowfish and Twofish support 3 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter

### 🌊 Stream ciphers

| Algorithm | Also known as            | Public class and methods |           Source            |
| --------- | ------------------------ | ------------------------ | :-------------------------: |
| XOR       | XOR cipher               | `XOR`                    |    [Wikipedia][xor-wiki]    |
| ChaCha20  |                          | `ChaCha20`               |     [RFC-8439][rfc8439]     |
| XChaCha20 |                          | `XChaCha20`              | [libsodium][sodium-xchacha] |
| Salsa20   | Salsa20/20, Snuffle 2005 | `Salsa20`                |   [Snuffle-2005][snuffle]   |
| XSalsa20  |                          | `XSalsa20`               | [libsodium][sodium-xsalsa]  |

### 🛡️ Authenticated encryption (AEAD)

| Algorithm          | Also known as                                 | Public class and methods |              Source              |
| ------------------ | --------------------------------------------- | ------------------------ | :------------------------------: |
| ChaCha20/Poly1305  | ChaCha20-Poly1305, `AEAD_CHACHA20_POLY1305`   | `ChaCha20Poly1305`       |       [RFC-8439][rfc8439]        |
| XChaCha20/Poly1305 | XChaCha20-Poly1305, `AEAD_XChaCha20_Poly1305` | `XChaCha20Poly1305`      | [libsodium][sodium-xchacha-aead] |
| XSalsa20/Poly1305  | NaCl secretbox, `crypto_secretbox`            | `XSalsa20Poly1305`       |  [libsodium][sodium-secretbox]   |

AES adds authenticated encryption through its `GCM`, `CCM` and `GCM-SIV`
([RFC-8452][rfc8452]) modes. `GCM-SIV` is for keys whose nonces might
repeat: a repeated nonce reveals only whether two messages, with their
additional data, are the same. It takes a 16- or 32-byte key.
`AES.siv(key)` ([RFC-5297][rfc5297], `AEAD_AES_SIV_CMAC_256`, `_384` and
`_512`) resists a repeated nonce the same way. It takes a 32-, 48- or
64-byte key, two AES keys, and puts the tag before the ciphertext. With
`nonceSize: 0` it is deterministic: the same message and additional data
always encrypt the same.
`XSalsa20Poly1305` is NaCl's `crypto_secretbox`, byte for byte: the tag
comes before the ciphertext, and it takes no additional data.
`ChaCha20Poly1305.original` is libsodium's original construction, with an
8-byte nonce. That nonce is too short to pick at random, so it has no `seal`
or `open`: pass a nonce to `encrypt` and `decrypt`.

### 🔏 Message authentication (MAC)

| Algorithm | Also known as      | Public class and methods |       Source        |
| --------- | ------------------ | ------------------------ | :-----------------: |
| AES-CMAC  | OMAC1, AES-CMAC-96 | `AESCMAC`                | [RFC-4493][rfc4493] |

`AES(key).cmac()` makes a tag that shows a message is unchanged and came
from a holder of the key, without encrypting it. It is a MAC of `hashlib`:
`sign`, `verify`, `createSink` and `bind` work as they do for HMAC. A tag
is 16 bytes, or `tagSize` 4 to 16 where a protocol fixes a shorter one:
AES-CMAC-96 ([RFC-4494][rfc4494]) is `cmac(tagSize: 12)`.

### ⚛️ Post-Quantum Cryptography

| Algorithm | Also known as         | Public class and methods |                     Source                      |
| --------- | --------------------- | ------------------------ | :---------------------------------------------: |
| ML-KEM    | Kyber, CRYSTALS-Kyber | `MLKEM`                  |            [NIST.FIPS.203][fips203]             |
| X-Wing    | MLKEM768-X25519       | `XWing`                  | [draft-connolly-cfrg-xwing-kem-11][xwing-draft] |

`MLKEM.kem512()`, `MLKEM.kem768()`, and `MLKEM.kem1024()` provide key
generation, encapsulation, and decapsulation, with optional deterministic key
generation from a 64-byte seed. ML-KEM is CRYSTALS-Kyber as NIST
standardized it: its keys and shared secrets differ from those of Kyber's
round-3 submission, so the two do not interoperate.

`XWing` is a hybrid KEM: ML-KEM-768 and X25519, whose secrets are hashed
into one that stays safe while either holds. Its decapsulation key is a
32-byte seed. It follows revision 11 of an Internet-Draft that may still
change; the CFRG's MLKEM768-X25519 is the same KEM, and TLS's
X25519MLKEM768 a different one.

### 🤝 Key agreement

| Algorithm | Also known as | Public class and methods |       Source        |
| --------- | ------------- | ------------------------ | :-----------------: |
| X25519    | Curve25519    | `X25519`                 | [RFC-7748][rfc7748] |

`X25519` makes key pairs of 32-byte keys, the public key of a private key,
and the shared secret of a private key and the other side's public key. It
refuses a public key of small order, whose shared secret is all zero.

## 🔐 Security notes

- **Never reuse a `(key, nonce)` pair.** Two messages under one key and
  nonce give away both messages in the stream ciphers, AES-CTR, AES-GCM,
  AES-CCM and the Poly1305 AEADs. With AES-GCM anyone can then forge tags
  under the key, and with the Poly1305 AEADs under that nonce. `seal` picks
  a random nonce for every message: a 24-byte one, as in
  XChaCha20-Poly1305, is safe for any practical number of messages, and a
  12-byte one for about 2^32 under one key. AES-GCM-SIV and AES-SIV are
  the exception: under a repeated nonce they reveal only whether two
  messages are the same.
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
- **ML-KEM, X-Wing and X25519 timing.** They follow the constant-time
  structure of their reference implementations, but Dart runtimes (JIT,
  AOT, dart2js) cannot guarantee constant-time execution. Consider the
  deployment environment before using them in side-channel-sensitive
  settings.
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
    `AES-CCM`, `AES-GCM-SIV`, `AES-SIV`, `ChaCha20-Poly1305`,
    `XChaCha20-Poly1305` or `XSalsa20-Poly1305`), as long as the object's
    key;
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

### Nonces that may repeat, or none (AES-SIV)

AES-SIV takes a nonce like the other AEADs, but a repeated one reveals
only whether two messages, with their additional data, are the same. With
`nonceSize: 0` it takes none: equal values encrypt the same, so a column
can be looked up by its ciphertext, and only that equality shows. Its key
holds two AES keys, 32, 48 or 64 bytes in all.

<!-- file: example/aes_siv_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 64 bytes: an AES-256 key for the tag (S2V), then one for the counter
  // mode; AES-SIV also takes 32 or 48 bytes
  final key = randomBytes(64);
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final siv = AES.siv(key);
  // a new random 16-byte nonce, then the 16-byte tag and the ciphertext
  final sealed = siv.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = siv.open(sealed, aad: aad);
  print('${siv.name}, ${siv.nonceSize}-byte nonce');
  print('sealed: ${toHex(sealed)}');
  print('opened: ${fromUtf8(opened)}');

  // With no nonce, the same message and additional data always give the
  // same output: a value can be looked up by its ciphertext, and only
  // equal values show as equal
  final lookup = AES.siv(key, nonceSize: 0);
  final column = toUtf8('users.email');
  final a = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
  final b = lookup.encrypt(toUtf8('alan@example.com'), nonce: [], aad: column);
  final c = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
  print('no nonce, different value: ${toHex(a) == toHex(b)}');
  print('no nonce, same value     : ${toHex(a) == toHex(c)}');
  print('opened: ${fromUtf8(lookup.decrypt(a, nonce: [], aad: column))}');

  siv.dispose();
  lookup.dispose();
}
```

### Wrapping keys (AES-KW)

A master key, the key-encryption key, protects the keys stored beside
the data they encrypt. `kw()` wraps a key of a multiple of 8 bytes, at
least 16, into 8 bytes more; `kwp()` wraps any length from 1 byte. Both
take no nonce and refuse a changed byte or a wrong key on unwrap. The
same key always wraps to the same bytes, which is safe for random keys
but shows a repeat of anything else.

<!-- file: example/aes_kw_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A long-lived master key, the key-encryption key, protects many data
  // keys: each record is sealed under its own random data key
  final master = AES(randomBytes(32));
  final dataKey = randomBytes(32);
  final record = AES(dataKey).gcm().sealString('a record');

  // Store the data key wrapped beside the record: 8 bytes longer, and
  // nothing to keep besides it, as there is no nonce
  final kw = master.kw();
  final stored = kw.wrap(dataKey);
  print('${kw.name}: ${dataKey.length} -> ${stored.length} bytes');

  // Unwrap it to open the record; never print or log a key
  print('opened: ${AES(kw.unwrap(stored)).gcm().openString(record)}');

  // A changed byte, or another master key, is refused
  stored[0] ^= 1;
  try {
    kw.unwrap(stored);
  } on AuthenticationException {
    print('changed: refused');
  }

  // KWP takes any length, such as a 20-byte secret, and gives it back exact
  final kwp = master.kwp();
  final secret = randomBytes(20);
  final padded = kwp.wrap(secret);
  print('${kwp.name}: ${secret.length} -> ${padded.length} bytes');
  print('same length back: ${kwp.unwrap(padded).length}');

  master.dispose();
}
```

### Signing messages (AES-CMAC)

A tag shows that a message is unchanged and came from a holder of the key,
where the message itself need not be secret, or a protocol such as LoRaWAN
names AES-CMAC. It needs no nonce, and `verify` compares in constant time.
A shorter tag is the start of the 16-byte one, and a guess passes a tag of
`n` bytes once in 2^(8n) tries.

<!-- file: example/aes_cmac_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A key shared by the sender and the receiver, and nothing else: CMAC
  // needs no nonce, and it encrypts nothing
  final aes = AES(randomBytes(16));
  final cmac = aes.cmac();

  // The sender sends the message with its 16-byte tag
  const message = 'turn the heating to 21 degrees';
  final tag = cmac.string(message);
  print('${cmac.name}: ${tag.hex()}');

  // The receiver checks the tag before it acts on the message
  print('unchanged: ${cmac.verify(tag.bytes, toUtf8(message))}');
  print('changed: ${cmac.verify(tag.bytes, toUtf8('$message!'))}');

  // A sink takes the message in chunks, as it arrives
  final sink = cmac.createSink()
    ..add(toUtf8('turn the heating '))
    ..add(toUtf8('to 21 degrees'));
  print('in chunks: ${sink.digest().hex() == tag.hex()}');

  // A protocol may fix a shorter tag, the start of the full one, such as
  // LoRaWAN's 4 bytes; a guess passes it once in about 4 billion tries
  final mic = aes.cmac(tagSize: 4).string(message);
  print('4-byte tag: ${mic.hex()}');

  aes.dispose();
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

### Hybrid key exchange (X-Wing)

X-Wing is used like ML-KEM, and its secret stays safe while either
ML-KEM-768 or X25519 holds. Alice's decapsulation key is a 32-byte seed,
all she needs to keep.

<!-- file: example/xwing_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  const xwing = XWing();

  // Alice keeps a 32-byte seed, her whole decapsulation key, and publishes
  // the encapsulation key made from it
  final seed = randomBytes(xwing.seedSize);
  final alice = xwing.keygen(seed: seed);

  // Bob encapsulates a shared secret with Alice's encapsulation key, and
  // sends her the cipher text
  final bob = xwing.encaps(alice.encapsulationKey);

  // Alice recovers the same secret from the cipher text with her seed
  final shared = xwing.decaps(seed, bob.cipherText);

  // Compare with isEqual; never print or log a secret
  print(xwing.name);
  print('match : ${shared.isEqual(bob.sharedSecret)}');

  // The secret is a 32-byte key: here, for AES-256-GCM
  final box = AES(bob.sharedSecret.bytes).gcm().sealString('hello Alice');
  print('opened: ${AES(shared.bytes).gcm().openString(box)}');
}
```

Each `decaps` derives the ML-KEM-768 and X25519 keys from the seed again,
and zeroes them when done. Like ML-KEM, X-Wing rejects a tampered cipher
text implicitly: the two sides get different secrets, and nothing throws.

### Key agreement (X25519)

Alice and Bob each make a key pair and send each other their public keys.
Each side combines its own private key with the other's public key, and
both get the same secret. No secret crosses the channel.

<!-- file: example/x25519_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  const x25519 = X25519();

  // Alice and Bob each make a key pair and send the public key to the other
  final alice = x25519.keygen();
  final bob = x25519.keygen();

  // Each combines their private key with the other's public key
  final atAlice = x25519.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = x25519.sharedSecret(bob.privateKey, alice.publicKey);

  // Compare with isEqual; never print or log a secret
  print(x25519.name);
  print('match : ${atAlice.isEqual(atBob)}');

  // Derive the key of a cipher with HKDF, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  final box = XChaCha20Poly1305(aliceKey).sealString('hello Bob');
  print('opened: ${XChaCha20Poly1305(bobKey).openString(box)}');
}
```

The shared secret is not a uniformly random key: derive keys from it with a
KDF that also takes both public keys, as RFC 7748 advises. Each side must
get the other's public key intact and from the right party, such as signed
or pinned: an attacker who swaps them in transit reads every message.
Unlike ML-KEM, X25519 is not safe against an attacker with a quantum
computer.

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
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XOR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.23 GB/s</b> ±5.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.19 GB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>591 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>321 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>82.7 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>88.6 MB/s ±2.5% &#128315;3.62x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>77.9 MB/s ±4.4% &#128315;4.21x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±0.8% &#128315;5.33x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>42.9 MB/s ±1% &#128315;7.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>40.7 MB/s ±2.7% &#128315;8.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>12.8 MB/s ±3.8% &#128315;6.44x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>236 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>213 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.8 MB/s ±0.4% &#128315;6.24x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.1 MB/s ±4.1% &#128315;6.63x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>7.45 MB/s ±3.3% &#128315;4.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±1.3% &#128315;7.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.7 MB/s ±2.7% &#128315;7.67x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.34 MB/s ±2.5% &#128315;5.84x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>317 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>311 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>56.4 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>88.4 MB/s ±0.6% &#128315;3.59x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>75.7 MB/s ±2.2% &#128315;4.11x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>12.6 MB/s ±2.2% &#128315;4.49x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>232 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>207 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>31.1 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.8 MB/s ±0.5% &#128315;6.12x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.6 MB/s ±3.7% &#128315;6.54x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.07 MB/s ±2.6% &#128315;5.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>313 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>321 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.6 MB/s ±1.3% &#128315;9.32x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.4 MB/s ±1.9% &#128315;9.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.9 MB/s ±2.8% &#128315;9.1x</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>310 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>304 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>66.7 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.2 MB/s</b> ±3.7% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 4.97x slower (12 cells) · PointyCastle 7.83x slower (9 cells)

### AES

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="3">AES-128 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>93.6 MB/s</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.5 MB/s ±0.3% &#128315;5.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>29.2 MB/s ±2.9% &#128315;3.21x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.57 MB/s ±2.8% &#128315;3.17x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.48 MB/s ±0.7% &#128315;70.99x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 MB/s ±0.8% &#128315;64.98x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.1 MB/s ±2.5% &#128315;21.74x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>93.7 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>83.5 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.3 MB/s</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.3 MB/s ±0.3% &#128315;5.13x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>28.1 MB/s ±2.7% &#128315;2.97x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.18 MB/s ±2.9% &#128315;3.1x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.46 MB/s ±0.7% &#128315;64.02x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.42 MB/s ±0.9% &#128315;58.91x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.06 MB/s ±3.2% &#128315;21.03x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>87.1 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.5 MB/s</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>21.1 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.1 MB/s ±0.5% &#128315;4.81x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>27 MB/s ±2.7% &#128315;2.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>6.78 MB/s ±1.7% &#128315;3.12x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 MB/s ±1.3% &#128315;60.52x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.4 MB/s ±1.6% &#128315;55.18x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.04 MB/s ±2.3% &#128315;20.3x</small></td>
  </tr>
  <tr>
    <td>AES-128 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>85.7 MB/s</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.3 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>84.2 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>68.4 MB/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>175 MB/s</b> ±18.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>150 MB/s ±5.6% &#128315;1.17x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>113 MB/s ±1.8% &#128315;1.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>12.5 MB/s ±1.5% &#128315;3.13x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.2 MB/s ±1.1% &#128315;7.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.7 MB/s ±1.7% &#128315;8.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.1 MB/s ±2.1% &#128315;9.52x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>152 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>34.4 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>130 MB/s ±1.2% &#128315;1.16x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>99.7 MB/s ±2.3% &#128315;1.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>11.1 MB/s ±2.1% &#128315;3.09x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.4 MB/s ±1.3% &#128315;7.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.3 MB/s ±2% &#128315;8.2x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.72 MB/s ±2.5% &#128315;9.25x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.7 MB/s</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>115 MB/s ±1.3% &#128315;1.17x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>88.7 MB/s ±3.5% &#128315;1.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>10.3 MB/s ±4.2% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.2 MB/s ±1.5% &#128315;7.84x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±4.8% &#128315;8.18x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.4 MB/s ±2.5% &#128315;9.04x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>104 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>94.5 MB/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.8 MB/s ±1.1% &#128315;9.57x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.7 MB/s ±3.1% &#128315;9.75x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.05 MB/s ±2.3% &#128315;13.73x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>83 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.3 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.7 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.5 MB/s ±1% &#128315;8.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.52 MB/s ±1.8% &#128315;8.96x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.88 MB/s ±1.9% &#128315;13.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.6 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.8 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.7 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.46 MB/s ±1.1% &#128315;8.71x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.62 MB/s ±2.1% &#128315;8.9x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.67 MB/s ±1.9% &#128315;13.54x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>98.1 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.5 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.3 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±6.6% &#128315;859.26x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.6 MB/s ±2.2% &#128315;9.01x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.88 MB/s ±2.9% &#128315;12.36x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>79.2 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.9 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>51.5 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>113 kB/s ±6.2% &#128315;703.92x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.28 MB/s ±2.4% &#128315;8.4x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.46 MB/s ±3.3% &#128315;11.55x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>72.5 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.1 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>47.6 MB/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>104 kB/s ±0.9% &#128315;697.3x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.45 MB/s ±0.2% &#128315;8.54x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.08 MB/s ±5% &#128315;11.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>90.7 MB/s</b> ±19.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.1 MB/s</b> ±4.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>59.7 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.3 MB/s ±5.9% &#128315;8.01x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.9 MB/s ±4.6% &#128315;8.76x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.82 MB/s ±4.9% &#128315;12.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78 MB/s</b> ±3.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.9 MB/s</b> ±5.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>50.2 MB/s</b> ±7.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.68 MB/s ±5.7% &#128315;8.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.51 MB/s ±3.1% &#128315;8.08x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.43 MB/s ±6.9% &#128315;11.33x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>69.8 MB/s</b> ±3.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>69.6 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>46.5 MB/s</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.75 MB/s ±4% &#128315;7.98x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±3% &#128315;8.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.12 MB/s ±4.7% &#128315;11.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±9.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>190 MB/s</b> ±4.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.8 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>60.8 MB/s ±5.7% &#128315;3.01x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>52.3 MB/s ±5.1% &#128315;3.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.36 MB/s ±2.5% &#128315;8.7x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.7 MB/s ±4.3% &#128315;8.82x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.8 MB/s ±5.2% &#128315;9.58x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.42 MB/s ±3.2% &#128315;9.81x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>155 MB/s</b> ±4.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±3.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>64.4 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>58.4 MB/s ±4.4% &#128315;2.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>50 MB/s ±3.9% &#128315;3.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.1 MB/s ±2% &#128315;7.95x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±4.9% &#128315;8.43x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.6 MB/s ±3.5% &#128315;8.59x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.93 MB/s ±3% &#128315;9.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>138 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.6 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>56.1 MB/s ±1.7% &#128315;2.53x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>47.8 MB/s ±3.7% &#128315;2.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.77 MB/s ±2.4% &#128315;7.8x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.7 MB/s ±2% &#128315;8.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.9 MB/s ±4.2% &#128315;8.66x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.36 MB/s ±3.9% &#128315;9.52x</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>184 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>170 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39.1 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.5 MB/s</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>182 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>175 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>40.6 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>24.3 MB/s ±1.3% &#128315;7.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.4 MB/s ±1.9% &#128315;8.19x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.28 MB/s ±2.1% &#128315;9.48x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>144 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>35.2 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21 MB/s ±1.6% &#128315;7.22x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.6 MB/s ±2.5% &#128315;7.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.87 MB/s ±2.7% &#128315;9.1x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±2.4% &#128315;7.35x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.4 MB/s ±2.3% &#128315;7.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.53 MB/s ±2.1% &#128315;9.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>179 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.9 MB/s ±1.3% &#128315;9.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.8 MB/s ±2% &#128315;9.68x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.95 MB/s ±2.7% &#128315;10.63x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.7 MB/s ±1% &#128315;8.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.9 MB/s ±2% &#128315;8.96x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.59 MB/s ±2.9% &#128315;10.32x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>134 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.6 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.8 MB/s ±0.8% &#128315;8.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>14.3 MB/s ±2.2% &#128315;8.8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.29 MB/s ±3.3% &#128315;9.89x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>180 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>173 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.2 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.7 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>134 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.8 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>209 MB/s</b> ±7.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>202 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>78.8 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.6 MB/s ±1.9% &#128315;9.23x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.8 MB/s ±0.3% &#128315;9.26x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>6.88 MB/s ±0.7% &#128315;11.46x</small></td>
  </tr>
  <tr>
    <td>AES-256 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.7 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>101 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>91.7 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.2 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>71.1 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65.9 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.6 MB/s</b> ±0.3% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 2.97x slower (27 cells) · PointyCastle 13.21x slower (75 cells)

### Key Wrap

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Wrap</th>
    <th>Unwrap</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>AES-128 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>484 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>445 kops/s</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>481 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 kops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>355 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>327 kops/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>353 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>321 kops/s</b> ±0.9% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Blowfish & Twofish

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">Blowfish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>57 kB/s ±11.4% &#128315;2609.07x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.3 MB/s ±2.9% &#128315;3.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>314 kB/s ±2.6% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>58.1 kB/s ±12.2% &#128315;2581.03x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.32 MB/s ±2.7% &#128315;3.38x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>312 kB/s ±2.6% &#128315;3.4x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>148 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>57.3 kB/s ±12.5% &#128315;2586.35x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.32 MB/s ±2.8% &#128315;3.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>314 kB/s ±2% &#128315;3.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>145 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.8 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>113 kB/s ±11.3% &#128315;1287.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.08 MB/s ±2.7% &#128315;3.44x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>311 kB/s ±3.1% &#128315;3.4x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>145 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>110 kB/s ±9.6% &#128315;1317.85x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.09 MB/s ±2.7% &#128315;3.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>309 kB/s ±2.6% &#128315;3.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±11.4% &#128315;1284.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.12 MB/s ±2.2% &#128315;3.46x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.1% &#128315;3.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.3% &#128315;3.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.24 MB/s ±2% &#128315;3.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.2% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.2% &#128315;3.54x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.25 MB/s ±2.5% &#128315;3.4x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.7% &#128315;3.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.5% &#128315;3.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.23 MB/s ±1.9% &#128315;3.43x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.5% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>129 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.3 MB/s</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.6 kB/s ±12.3% &#128315;3539.41x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>39.6 MB/s ±2.4% &#128315;3.25x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.48 MB/s ±0.9% &#128315;2.29x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>116 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.9 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.5 kB/s ±12.9% &#128315;3560.38x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36.9 MB/s ±3% &#128315;3.13x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.67 MB/s ±1.7% &#128315;2.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.84 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.6 kB/s ±12.1% &#128315;3551.68x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.7 MB/s ±2% &#128315;3.11x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.07 MB/s ±1% &#128315;2.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>193 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>112 kB/s ±9.5% &#128315;1719.81x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36.6 MB/s ±1.8% &#128315;3.41x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.38 MB/s ±1.6% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>194 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>112 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.81 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±10% &#128315;1707.13x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.5 MB/s ±1.7% &#128315;3.25x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.59 MB/s ±1.3% &#128315;2.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>193 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.73 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±10.6% &#128315;1690.64x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>32.6 MB/s ±1.8% &#128315;3.22x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.01 MB/s ±1.7% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>186 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>121 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>9.91 MB/s</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±1% &#128315;4.12x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>35.6 MB/s ±2.3% &#128315;3.41x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.35 MB/s ±1.5% &#128315;2.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>187 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>110 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.72 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.4 MB/s ±0.9% &#128315;4.11x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>33.6 MB/s ±2.8% &#128315;3.27x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.56 MB/s ±1.9% &#128315;2.17x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.63 MB/s</b> ±3.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.2 MB/s ±0.9% &#128315;4.09x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>31.7 MB/s ±3.3% &#128315;3.23x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.99 MB/s ±2.1% &#128315;2.22x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 13.34x slower (54 cells)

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
    <td><code>████████████████</code> <br> <small><b>32.1 kops/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.1 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.2 kops/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.26 kops/s ±1.4% &#128315;9.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.01 kops/s ±1.8% &#128315;9.02x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.39 kops/s ±2% &#128315;8.44x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>20.2 kops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>17.4 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.3 kops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.93 kops/s ±0.8% &#128315;10.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.76 kops/s ±0.8% &#128315;9.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.44 kops/s ±1.5% &#128315;9.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.1 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>11.7 kops/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>9.19 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.2 kops/s ±0.8% &#128315;10.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.12 kops/s ±0.7% &#128315;10.39x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>952 ops/s ±1% &#128315;9.65x</small></td>
  </tr>
  <tr>
    <td>X-Wing</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.4 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.73 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.67 kops/s</b> ±1.3% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** pqcrypto 9.74x slower (9 cells)

### Key Agreement

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Shared Secret</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">X25519</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>40.7 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.2 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.15 kops/s ±2.2% &#128315;18.89x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.17 kops/s ±0.2% &#128315;7.01x</small></td>
  </tr>
</tbody>
</table>

> Measured on 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.3 (stable) (Tue Dec 8 00:01:08 2026 -0800) on "windows_x64", AOT; peak memory 71.1 MiB
<!-- end BENCHMARK.md -->

## 📄 License

BSD 3-Clause License. See the [LICENSE](LICENSE) file for details. Issues and
contributions are welcome at
[github.com/bitanon/cipherlib](https://github.com/bitanon/cipherlib).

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
[fips197]: https://doi.org/10.6028/NIST.FIPS.197-upd1
[blowfish]: https://www.schneier.com/academic/blowfish/
[twofish]: https://www.schneier.com/academic/twofish/
[xor-wiki]: https://en.wikipedia.org/wiki/XOR_cipher
[rfc8439]: https://www.rfc-editor.org/rfc/rfc8439.html
[sodium-xchacha]: https://doc.libsodium.org/advanced/stream_ciphers/xchacha20
[snuffle]: https://cr.yp.to/snuffle/spec.pdf
[sodium-xsalsa]: https://doc.libsodium.org/advanced/stream_ciphers/xsalsa20
[sodium-xchacha-aead]: https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction
[sodium-secretbox]: https://doc.libsodium.org/secret-key_cryptography/secretbox
[rfc8452]: https://www.rfc-editor.org/rfc/rfc8452.html
[rfc5297]: https://www.rfc-editor.org/rfc/rfc5297
[rfc3394]: https://www.rfc-editor.org/rfc/rfc3394
[rfc5649]: https://www.rfc-editor.org/rfc/rfc5649
[rfc4493]: https://www.rfc-editor.org/rfc/rfc4493
[rfc4494]: https://www.rfc-editor.org/rfc/rfc4494
[fips203]: https://doi.org/10.6028/NIST.FIPS.203
[xwing-draft]: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11
[rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
[ieee1619]: https://standards.ieee.org/ieee/1619/11552/
