<h1 align="center">cipherlib</h1>

<p align="center">
  <b>Fast, pure-Dart ciphers, authenticated encryption, and post-quantum key exchange.</b>
</p>

<p align="center">
  AES(10 modes) &middot; Blowfish &middot; Twofish &middot; ChaCha20 &middot; XChaCha20 &middot; Salsa20 &middot; XSalsa20 &middot; Poly1305-AEAD &middot; AES-GCM &middot; AES-CCM &middot; ML-KEM &middot; XOR
</p>

<p align="center">
  <a href="https://pub.dev/packages/cipherlib"><img src="https://img.shields.io/pub/v/cipherlib?label=pub" alt="package version"></a>
  <a href="https://dart.dev/guides/whats-new"><img src="https://img.shields.io/badge/dart-%3E%3D%203.0.0-0175C2?logo=dart&amp;logoColor=white" alt="dart support"></a>
  <a href="https://pub.dev/packages/cipherlib/score"><img src="https://img.shields.io/pub/likes/cipherlib?logo=dart" alt="likes"></a>
  <a href="https://pub.dev/packages/cipherlib/score"><img src="https://img.shields.io/pub/points/cipherlib?logo=dart&amp;color=teal" alt="pub points"></a>
  <a href="https://codecov.io/gh/bitanon/cipherlib"><img src="https://codecov.io/gh/bitanon/cipherlib/graph/badge.svg?token=ISIYJ8MNI0" alt="codecov"></a>
  <a href="https://github.com/bitanon/cipherlib/actions/workflows/test.yml"><img src="https://github.com/bitanon/cipherlib/actions/workflows/test.yml/badge.svg" alt="Test"></a>
  <a href="https://deepwiki.com/bitanon/cipherlib"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
</p>

<p align="center">
  Docs, guides, benchmarks and API reference: <a href="https://bitanon.dev/cipherlib/"><b>bitanon.dev/cipherlib</b></a>
</p>

A pure-Dart cryptography library: modern stream ciphers, authenticated
encryption, a full AES mode set, and post-quantum cryptography with no
native bindings and a single dependency.

- AES in ten modes, including GCM, CCM, CTR and XTS
- ChaCha20, XChaCha20, Salsa20 and XSalsa20 stream ciphers
- ChaCha20-Poly1305 and XChaCha20-Poly1305 authenticated encryption
- ML-KEM-512, 768 and 1024 post-quantum key exchange (FIPS 203)
- Blowfish and Twofish block ciphers
- Pure Dart for the VM, Flutter and the web, with one dependency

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

|     | Feature                      | What you get                                                                                                                                                                      |
| :-: | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 🌍  | **Runs on every platform**   | Pure Dart with no native code or FFI, so the same library works everywhere Dart does: the VM, Flutter (Android, iOS, Windows, macOS, Linux), and the web (dart2js and dart2wasm). |
| 🛡️  | **Authenticated by default** | AES-GCM, AES-CCM, and a Poly1305 variant of ChaCha20, XChaCha20, Salsa20, and XSalsa20, each with a constant-time tag check that rejects tampered messages.                       |
| 🧱  | **Broad AES coverage**       | Ten modes, from ECB and CBC to GCM, CCM, and XTS.                                                                                                                                 |
| 🌊  | **One-shot or streaming**    | Encrypt a buffer in a single call, or pipe a `Stream<List<int>>` through any cipher as a `StreamTransformer`.                                                                     |
| ⚛️  | **Post-quantum ready**       | ML-KEM-512/768/1024 (FIPS 203) for quantum-resistant key exchange.                                                                                                                |
| ⚡  | **Fast**                     | Outruns `PointyCastle` and `cryptography` in nearly every benchmark, see the [benchmarks](#-benchmarks) below.                                                                    |

## 📦 Install

```yaml
dart pub add cipherlib
```

A single import allows access to every algorithm:

```dart
import 'package:cipherlib/cipherlib.dart';
```

Two optional companions pair well with it — `codecs` for hex/UTF-8 conversion
(re-exported from `hashlib`) and `random` for secure key and nonce generation:

```dart
import 'package:cipherlib/codecs.dart'; // toHex, fromHex, toUtf8, fromUtf8
import 'package:cipherlib/random.dart'; // randomBytes
```

Full API reference:
[cipherlib library](https://pub.dev/documentation/cipherlib/latest/cipherlib/cipherlib-library.html).

## ⚡ Quickstart

AES-256-GCM is the recommended default for most applications: it encrypts and
authenticates in one step, and decryption fails loudly if the ciphertext or
the associated data bound to it was modified.

<!-- file: example/aes_gcm_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32); // AES-256
  final nonce = randomBytes(12); // Recommended IV size for GCM
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aes = AES(key).gcm(nonce, aad: aad);
  final sealed = aes.encrypt(plain);
  final opened = aes.decrypt(sealed);

  print('AES-256-GCM');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('aad   : ${fromUtf8(aad)}');
  print('cipher: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
}
```

Every snippet in this README is also a runnable program in the
[example](https://github.com/bitanon/cipherlib/tree/main/example) folder.

## 🧬 Supported algorithms

### 🧱 Block ciphers

| Algorithm | Public class and methods |    Source     |
| --------- | ------------------------ | :-----------: |
| AES       | `AES`                    | NIST.FIPS.197 |
| Blowfish  | `Blowfish`               | Blowfish-1993 |
| Twofish   | `Twofish`                | Twofish-1998  |

AES supports 10 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter
- `GCM` - Galois/Counter Mode _(authenticated)_
- `CCM` - Counter with CBC-MAC _(authenticated)_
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
| XOR       | `XOR`, `xor`             |  Wikipedia   |
| ChaCha20  | `ChaCha20`, `chacha20`   |   RFC-8439   |
| XChaCha20 | `XChaCha20`, `xchacha20` |  libsodium   |
| Salsa20   | `Salsa20`, `salsa20`     | Snuffle-2005 |
| XSalsa20  | `XSalsa20`, `xsalsa20`   |  libsodium   |

### 🛡️ Authenticated encryption (AEAD)

| Algorithm          | Public class and methods                 |    Source    |
| ------------------ | ---------------------------------------- | :----------: |
| ChaCha20/Poly1305  | `ChaCha20Poly1305`, `chacha20poly1305`   |   RFC-8439   |
| XChaCha20/Poly1305 | `XChaCha20Poly1305`, `xchacha20poly1305` |  libsodium   |
| Salsa20/Poly1305   | `Salsa20Poly1305`, `salsa20poly1305`     | Snuffle-2005 |
| XSalsa20/Poly1305  | `XSalsa20Poly1305`, `xsalsa20poly1305`   |  libsodium   |

AES adds authenticated encryption through its `GCM` and `CCM` modes.

### ⚛️ Post-Quantum Cryptography

| Algorithm | Public class and methods |    Source     |
| --------- | ------------------------ | :-----------: |
| ML-KEM    | `MLKEM`                  | NIST.FIPS.203 |

`MLKEM.kem512()`, `MLKEM.kem768()`, and `MLKEM.kem1024()` provide key
generation, encapsulation, and decapsulation, with optional deterministic key
generation from a 64-byte seed.

## 🔐 Security notes

- **Never reuse a `(key, nonce)` pair.** For the stream ciphers and for
  AES-CTR/GCM/CCM, encrypting two messages under the same key and nonce
  destroys confidentiality — and for GCM/CCM it also lets an attacker forge
  tags. Use a fresh random nonce (or a strictly increasing counter) per
  message; XChaCha20/XSalsa20's 24-byte nonce is large enough to randomize
  safely.
- **AES is not constant-time.** The pure-Dart AES uses table lookups, which
  are not guaranteed to run in constant time. Weigh the deployment environment
  before using it where cache-timing side channels matter.
- **ML-KEM timing.** The implementation follows the constant-time structure of
  the reference implementation, but Dart runtimes (JIT, AOT, dart2js) cannot
  guarantee constant-time execution. Consider the deployment environment before
  using ML-KEM in side-channel-sensitive settings.

## 🍳 Recipes

### ChaCha20-Poly1305

A fast software AEAD, well suited to mobile and network protocols. The one-shot
function returns both the ciphertext (`.data`) and the tag (`.mac`); pass the
tag back on decryption and a mismatch throws.

<!-- file: example/chacha20_poly1305_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final nonce = randomBytes(12);
  final aad = toUtf8('content-type=application/json');
  final message = toUtf8('{"event":"payment.settled","id":42}');

  final sealed = chacha20poly1305(
    message,
    key,
    nonce: nonce,
    aad: aad,
  );

  final opened = chacha20poly1305(
    sealed.data,
    key,
    nonce: nonce,
    aad: aad,
    mac: sealed.mac.bytes,
  );

  print('ChaCha20-Poly1305');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('tag   : ${sealed.mac.hex()}');
  print('cipher: ${toHex(sealed.data)}');
  print('plain : ${fromUtf8(opened.data)}');
}
```

### XChaCha20 (extended nonce)

XChaCha20 widens the nonce to 24 bytes, so a random nonce per message is safe
without tracking a counter. Append `poly1305` (`xchacha20poly1305`) for the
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

  final cipher = xchacha20(plain, key, nonce: nonce);
  final opened = xchacha20(cipher, key, nonce: nonce);

  print('XChaCha20');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(opened)}');
}
```

### AES-CBC with PKCS#7 padding

For interoperability with systems that expect classic block modes. `AES.pkcs7`
adds and strips padding automatically, and `encryptString`/`decrypt` handle the
UTF-8 conversion.

<!-- file: example/aes_cbc_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final iv = randomBytes(16);
  final plain = 'Confidential invoice payload';

  // PKCS7 is the common padding choice for block modes like CBC.
  final cbc = AES.pkcs7(key).cbc(iv);
  final cipher = cbc.encryptString(plain);
  final opened = cbc.decrypt(cipher);

  print('AES-256-CBC + PKCS7');
  print('key   : ${toHex(key)}');
  print('iv    : ${toHex(iv)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(opened)}');
}
```

### Streaming large data

Every stream cipher is a `StreamTransformer<List<int>, Uint8List>`, so a
`Stream<List<int>>` can be piped through `cipher.bind(...)` (or
`stream.transform(cipher)`) and processed chunk by chunk without buffering the
whole message in memory:

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final key = randomBytes(32);
  final nonce = randomBytes(12);
  final chacha = ChaCha20(key, nonce);

  final plainChunks = Stream<List<int>>.fromIterable([
    toUtf8('a streamed '),
    toUtf8('message'),
  ]);

  await for (final encrypted in chacha.bind(plainChunks)) {
    print(toHex(encrypted));
  }
}
```

For byte-by-byte `Stream<int>` sources, use the `stream()` extension instead of
`bind`.

### Detecting tampering

Authenticated ciphers reject modified input instead of returning garbage —
flipping a single bit of the tag makes decryption throw a `StateError`:

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final nonce = randomBytes(24);
  final sealed = xchacha20poly1305(
    toUtf8('integrity protected'),
    key,
    nonce: nonce,
  );

  // Flip one bit of the tag to simulate tampering in transit.
  final badTag = List<int>.from(sealed.mac.bytes)..[0] ^= 0xff;

  try {
    xchacha20poly1305(sealed.data, key, nonce: nonce, mac: badTag);
    print('accepted (unexpected)');
  } on StateError catch (e) {
    print('rejected: ${e.message}');
  }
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
ciphertext does not throw — ML-KEM performs _implicit rejection_ and returns a
deterministic but unrelated secret, so the two sides simply fail to agree.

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
    <td><code>████████████████</code> <br> <small><b>16.1 Gbps</b> ±7.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>21.99 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.83 Gbps</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.38 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.37 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>750 Mbps</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>257 Mbps ±1.4% &#128315;9.26x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>251 Mbps ±0.5% &#128315;9.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>90.88 Mbps ±1% &#128315;8.25x</small></td>
  </tr>
  <tr>
    <td>Salsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.72 Gbps</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.57 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>297 Mbps</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.38 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.25 Gbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>471 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.75 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.52 Gbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>238 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.55 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.49 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>579 Mbps</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>685 Mbps ±0.5% &#128315;3.72x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>599 Mbps ±1.2% &#128315;4.16x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>122 Mbps ±2.9% &#128315;4.76x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>344 Mbps ±0.5% &#128315;7.41x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>325 Mbps ±2.2% &#128315;7.66x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>101 Mbps ±0.8% &#128315;5.74x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.84 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.62 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>260 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>300 Mbps ±0.2% &#128315;6.13x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>256 Mbps ±3.6% &#128315;6.34x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>58.35 Mbps ±10% &#128315;4.46x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>236 Mbps ±0.2% &#128315;7.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>219 Mbps ±0.8% &#128315;7.42x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>49.92 Mbps ±7.3% &#128315;5.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.51 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.35 Gbps</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>409 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>679 Mbps ±1.5% &#128315;3.7x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>577 Mbps ±3% &#128315;4.07x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>98.44 Mbps ±4.2% &#128315;4.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.82 Gbps</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.57 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>224 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>299 Mbps ±0.5% &#128315;6.08x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>248 Mbps ±3.5% &#128315;6.34x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>48.15 Mbps ±2.3% &#128315;4.65x</small></td>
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
    <td><code>████████████████</code> <br> <small><b>1.32 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.24 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>276 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>1.2 Gbps ±2.1% &#128315;1.1x</small></td>
    <td><code>████████████░░░░</code> <br> <small>907 Mbps ±1.5% &#128315;1.37x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>98.08 Mbps ±2.8% &#128315;2.81x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>172 Mbps ±2.8% &#128315;7.68x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>154 Mbps ±1.3% &#128315;8.04x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.74 Mbps ±0.5% &#128315;8.69x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.1 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.01 Gbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>248 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>1.06 Gbps ±0.6% &#128315;1.04x</small></td>
    <td><code>█████████████░░░</code> <br> <small>793 Mbps ±1.6% &#128315;1.28x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>88.38 Mbps ±3.2% &#128315;2.8x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>153 Mbps ±0.5% &#128315;7.22x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>135 Mbps ±0.6% &#128315;7.52x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>28.76 Mbps ±0.5% &#128315;8.61x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>984 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>898 Mbps</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>215 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>934 Mbps ±0.7% &#128315;1.05x</small></td>
    <td><code>█████████████░░░</code> <br> <small>712 Mbps ±1.9% &#128315;1.26x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>82.27 Mbps ±2.6% &#128315;2.62x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>136 Mbps ±0.8% &#128315;7.24x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>121 Mbps ±1.3% &#128315;7.45x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>26.5 Mbps ±0.4% &#128315;8.13x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>420 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>395 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>160 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>82.38 Mbps ±1% &#128315;5.1x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>73.66 Mbps ±1.1% &#128315;5.37x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.92 Mbps ±2.2% &#128315;10.03x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>367 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>347 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 Mbps</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>72.69 Mbps ±1% &#128315;5.05x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>64.79 Mbps ±0.4% &#128315;5.36x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>14.43 Mbps ±2.2% &#128315;9.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>340 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>324 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>130 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>65.22 Mbps ±1.1% &#128315;5.21x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>58.28 Mbps ±1.1% &#128315;5.56x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>13.02 Mbps ±2% &#128315;9.99x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>579 Mbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>566 Mbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>376 Mbps</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>893 Kbps ±9.1% &#128315;648.17x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>81.95 Mbps ±1.1% &#128315;6.9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>37.65 Mbps ±0.5% &#128315;9.99x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>480 Mbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>467 Mbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>338 Mbps</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>885 Kbps ±10.5% &#128315;542.33x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>71.49 Mbps ±2.5% &#128315;6.54x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>34.34 Mbps ±1.3% &#128315;9.84x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>430 Mbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>429 Mbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>295 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>876 Kbps ±8.9% &#128315;490.3x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>64.6 Mbps ±1% &#128315;6.64x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.97 Mbps ±0.4% &#128315;9.21x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.37 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.34 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>535 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>502 Mbps ±1.3% &#128315;2.74x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>424 Mbps ±1.5% &#128315;3.15x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>66.57 Mbps ±4.4% &#128315;8.04x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>159 Mbps ±0.7% &#128315;8.63x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>151 Mbps ±1.1% &#128315;8.86x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>57.9 Mbps ±1.9% &#128315;9.24x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.12 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>489 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>473 Mbps ±1.3% &#128315;2.36x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>400 Mbps ±1.1% &#128315;2.7x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>64.53 Mbps ±2.3% &#128315;7.57x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>141 Mbps ±1.1% &#128315;7.92x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>134 Mbps ±0.8% &#128315;8.08x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>53.26 Mbps ±0.9% &#128315;9.18x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>980 Mbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>948 Mbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>428 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>442 Mbps ±3.8% &#128315;2.22x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>378 Mbps ±0.7% &#128315;2.51x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>62.22 Mbps ±2.7% &#128315;6.88x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>125 Mbps ±0.7% &#128315;7.82x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>120 Mbps ±0.4% &#128315;7.92x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>49.48 Mbps ±1.2% &#128315;8.65x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.34 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.26 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>292 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>189 Mbps ±0.3% &#128315;7.1x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>166 Mbps ±0.6% &#128315;7.6x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.84 Mbps ±3% &#128315;8.9x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.09 Gbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.02 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>265 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>163 Mbps ±1.2% &#128315;6.68x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>144 Mbps ±0.6% &#128315;7.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.19 Mbps ±0.7% &#128315;8.78x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>984 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>911 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>233 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>145 Mbps ±0.5% &#128315;6.8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>127 Mbps ±2.4% &#128315;7.18x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.4 Mbps ±1.2% &#128315;8.5x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>663 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>590 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>141 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>150 Mbps ±1.6% &#128315;4.43x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>247 Mbps ±2% &#128315;2.39x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>62.01 Mbps ±0.9% &#128315;2.28x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.19 Mbps ±1.5% &#128315;59.27x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>10.97 Mbps ±1.5% &#128315;53.79x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>8.17 Mbps ±1.1% &#128315;17.31x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>579 Mbps</b> ±7.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>525 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>131 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>145 Mbps ±2.5% &#128315;4x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>237 Mbps ±0.3% &#128315;2.22x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>58.57 Mbps ±1.1% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>10.98 Mbps ±2.3% &#128315;52.76x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>10.74 Mbps ±1.6% &#128315;48.9x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.88 Mbps ±0.6% &#128315;16.64x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>558 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>495 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>118 Mbps</b> ±5.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>146 Mbps ±1.7% &#128315;3.81x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>227 Mbps ±0.8% &#128315;2.18x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>54.45 Mbps ±2% &#128315;2.18x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>10.99 Mbps ±1.5% &#128315;50.82x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>10.67 Mbps ±1% &#128315;46.41x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.6 Mbps ±1.1% &#128315;15.58x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.28 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>305 Mbps</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>156 Mbps ±0.8% &#128315;8.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>140 Mbps ±0.4% &#128315;8.72x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.64 Mbps ±1% &#128315;9.97x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.07 Gbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>996 Mbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>262 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>139 Mbps ±0.6% &#128315;7.69x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>124 Mbps ±0.4% &#128315;8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.8 Mbps ±1.4% &#128315;9.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>946 Mbps</b> ±5.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>881 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>234 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>124 Mbps ±1.9% &#128315;7.65x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>111 Mbps ±2% &#128315;7.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>25.53 Mbps ±1.6% &#128315;9.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>534 Mbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>522 Mbps</b> ±3.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>353 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>89.48 Mbps ±0.9% &#128315;5.97x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>85.36 Mbps ±2.4% &#128315;6.12x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>37.3 Mbps ±2.8% &#128315;9.47x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>437 Mbps</b> ±5.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>445 Mbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>310 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>76.22 Mbps ±5.5% &#128315;5.73x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>74.81 Mbps ±1.7% &#128315;5.95x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.75 Mbps ±3% &#128315;9.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>406 Mbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>407 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>275 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>68.8 Mbps ±1.3% &#128315;5.91x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>67.21 Mbps ±0.5% &#128315;6.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.81 Mbps ±1.7% &#128315;8.63x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.3 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.24 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>322 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.08 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.01 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>278 Mbps</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>964 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>881 Mbps</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>231 Mbps</b> ±12.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.29 Gbps</b> ±5.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 Gbps</b> ±15.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>283 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.02 Gbps</b> ±10.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>918 Mbps</b> ±16.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>238 Mbps</b> ±11.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>841 Mbps</b> ±23.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>797 Mbps</b> ±19% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>201 Mbps</b> ±15.3% &#127775;</small></td>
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
    <td><code>████████████████</code> <br> <small><b>1.45 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>732 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.17 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>432 Kbps ±8.6% &#128315;3342.5x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>314 Mbps ±2.7% &#128315;2.33x</small></td>
    <td><code>█████████████░░░</code> <br> <small>35.34 Mbps ±1.9% &#128315;1.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>637 Mbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.87 Mbps</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>446 Kbps ±5.3% &#128315;3332.14x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>294 Mbps ±3% &#128315;2.17x</small></td>
    <td><code>██████████████░░</code> <br> <small>28.92 Mbps ±2.4% &#128315;1.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>578 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>443 Kbps ±5.4% &#128315;3334.74x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>273 Mbps ±2.6% &#128315;2.12x</small></td>
    <td><code>█████████████░░░</code> <br> <small>23.8 Mbps ±1.4% &#128315;1.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.46 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>728 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.92 Mbps</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>886 Kbps ±6.5% &#128315;1644.74x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>289 Mbps ±1.7% &#128315;2.52x</small></td>
    <td><code>█████████████░░░</code> <br> <small>34.21 Mbps ±1.7% &#128315;1.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.44 Gbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>631 Mbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.39 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>891 Kbps ±6.4% &#128315;1618.67x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>273 Mbps ±1.7% &#128315;2.32x</small></td>
    <td><code>██████████████░░</code> <br> <small>27.83 Mbps ±1.8% &#128315;1.16x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.45 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>574 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.07 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>897 Kbps ±6.4% &#128315;1618.66x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>257 Mbps ±1.6% &#128315;2.24x</small></td>
    <td><code>█████████████░░░</code> <br> <small>23.23 Mbps ±1.2% &#128315;1.21x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.45 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>716 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.87 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>335 Mbps ±0.5% &#128315;4.32x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>260 Mbps ±1.5% &#128315;2.75x</small></td>
    <td><code>████████████░░░░</code> <br> <small>33.4 Mbps ±2.4% &#128315;1.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.45 Gbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>619 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.79 Mbps</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>335 Mbps ±0.7% &#128315;4.33x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>248 Mbps ±1.7% &#128315;2.5x</small></td>
    <td><code>█████████████░░░</code> <br> <small>27.52 Mbps ±1.4% &#128315;1.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.45 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>570 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.26 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>335 Mbps ±0.3% &#128315;4.34x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>235 Mbps ±2.2% &#128315;2.43x</small></td>
    <td><code>█████████████░░░</code> <br> <small>23.02 Mbps ±1.5% &#128315;1.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.14 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.32 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>467 Kbps ±10.3% &#128315;2451.16x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>66.4 Mbps ±2% &#128315;1.87x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±1.8% &#128315;1.73x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.14 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.29 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>470 Kbps ±9.4% &#128315;2431.87x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>66.63 Mbps ±1.2% &#128315;1.85x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±1.7% &#128315;1.71x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.14 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>123 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.29 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>467 Kbps ±9.8% &#128315;2438.1x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>66.31 Mbps ±1.1% &#128315;1.86x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±2.1% &#128315;1.72x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.13 Gbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.29 Mbps</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>917 Kbps ±8.4% &#128315;1231.51x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>64.89 Mbps ±0.4% &#128315;1.91x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.49 Mbps ±1.7% &#128315;1.73x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.14 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>123 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.28 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>926 Kbps ±7.3% &#128315;1226.09x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>64.56 Mbps ±0.6% &#128315;1.9x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±1.5% &#128315;1.71x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.13 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>123 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.29 Mbps</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>912 Kbps ±8% &#128315;1238.5x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>64.65 Mbps ±0.8% &#128315;1.9x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±1.6% &#128315;1.71x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.19 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.3 Mbps</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>350 Mbps ±0.3% &#128315;3.39x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>65.81 Mbps ±1% &#128315;1.88x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.49 Mbps ±1.9% &#128315;1.72x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.19 Gbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.3 Mbps</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>350 Mbps ±0.7% &#128315;3.39x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>65.86 Mbps ±0.8% &#128315;1.88x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.5 Mbps ±1.6% &#128315;1.72x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.19 Gbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 Mbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.31 Mbps</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>351 Mbps ±0.3% &#128315;3.39x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>65.99 Mbps ±0.8% &#128315;1.87x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.51 Mbps ±1.8% &#128315;1.72x</small></td>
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
    <td><code>████████████████</code> <br> <small><b>28.97K ops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.8K ops/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.49K ops/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.16K ops/s ±0.8% &#128315;9.17x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.91K ops/s ±0.6% &#128315;8.51x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.35K ops/s ±1.2% &#128315;8.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>18.35K ops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.94K ops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.99K ops/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.89K ops/s ±1% &#128315;9.72x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.71K ops/s ±0.9% &#128315;9.33x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.42K ops/s ±1% &#128315;9.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>12.1K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.78K ops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.98K ops/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.17K ops/s ±1.1% &#128315;10.35x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.09K ops/s ±1.3% &#128315;9.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>929.15 ops/s ±0.9% &#128315;9.66x</small></td>
  </tr>
</tbody>
</table>

> All benchmarks are done on _AMD Ryzen 7 5800X_ CPU + _3200MHz_ RAM using compiled _exe_
>
> Dart SDK version: 3.14.2 (stable) (Tue Dec 1 00:07:37 2026 -0800) on "windows_x64"

<!-- end BENCHMARK.md -->

## 📄 License

BSD 3-Clause License. See the [LICENSE](LICENSE) file for details. Issues and
contributions are welcome at
[github.com/bitanon/cipherlib](https://github.com/bitanon/cipherlib).
