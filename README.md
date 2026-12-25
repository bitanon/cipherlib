<h1 align="center">
  <img src="https://raw.githubusercontent.com/bitanon/cipherlib/main/brand/icon.png" width="128" alt="The cipherlib logo: two violet halves closing around an amber dot"><br>
  cipherlib
</h1>

<p align="center">
  <b>Fast, pure-Dart ciphers, authenticated encryption, key exchange and signatures, post-quantum included.</b>
</p>

<p align="center">
  AES (17 modes) &middot; Blowfish &middot; Twofish &middot; ChaCha20 &middot; XChaCha20 &middot; Salsa20 &middot; XSalsa20 &middot; XOR &middot; Poly1305-AEAD &middot; AES-GCM &middot; AES-CCM &middot; AES-GCM-SIV &middot; AES-SIV &middot; AES-EAX &middot; AES-OCB &middot; AES-KW &middot; AES-FF1 &middot; AES-CMAC &middot; X25519 &middot; ECDH (P-256, P-384, P-521) &middot; ML-KEM (Kyber) &middot; X-Wing &middot; MLKEM1024-P384 &middot; Ed25519 &middot; ECDSA (P-256, P-384, P-521) &middot; ML-DSA (Dilithium) &middot; HashML-DSA &middot; SLH-DSA (SPHINCS+) &middot; LMS / HSS &middot; XMSS / XMSS^MT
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
  <b>
    <a href="https://bitanon.dev/cipherlib/">Website</a> &nbsp;|&nbsp;
    <a href="https://bitanon.dev/cipherlib/guides/">Guides</a> &nbsp;|&nbsp;
    <a href="https://bitanon.dev/cipherlib/benchmarks/">Benchmarks</a> &nbsp;|&nbsp;
    <a href="https://bitanon.dev/cipherlib/api/">API</a> &nbsp;|&nbsp;
    <a href="https://bitanon.dev/cipherlib/changelog/">Changelog</a>
  </b>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/bitanon/cipherlib/main/screenshots/showcase.png" alt="The output of example/showcase_example.dart in a terminal: a message encrypted and decrypted with XChaCha20-Poly1305, and a changed copy rejected; the same message with AES-GCM, AES-GCM-SIV and AES-CBC; 200 KiB sealed and opened in chunks; a key agreed with ML-KEM-768; and a message signed with Ed25519" width="560">
  <br>
  <sub>The output of <a href="https://github.com/bitanon/cipherlib/blob/main/example/showcase_example.dart"><code>example/showcase_example.dart</code></a>, as printed.</sub>
</p>

A pure-Dart cryptography library: modern stream ciphers, authenticated
encryption, a full AES mode set, key agreement with X25519 and the NIST
curves P-256, P-384 and P-521, public-key encryption with HPKE, ECDSA and
Ed25519 signatures, post-quantum
key exchange with ML-KEM, FrodoKEM and the hybrids
X-Wing and MLKEM1024-P384, post-quantum signatures with ML-DSA and
SLH-DSA, and the verification of LMS, HSS, XMSS and XMSS^MT signatures,
with no native bindings and a single dependency.

`cipherlib` is the top layer of a three-package family:

<p align="center">
  <a href="https://pub.dev/packages/convertlib"><img src="https://img.shields.io/badge/convertlib-b45309?style=for-the-badge&amp;logo=dart" alt="convertlib"></a>
  &rarr;
  <a href="https://pub.dev/packages/hashlib"><img src="https://img.shields.io/badge/hashlib-15803d?style=for-the-badge&amp;logo=dart" alt="hashlib"></a>
  &rarr;
  <a href="https://pub.dev/packages/cipherlib"><img src="https://img.shields.io/badge/cipherlib-6d5ce7?style=for-the-badge&amp;logo=dart" alt="cipherlib"></a>
</p>

It reuses `hashlib` for the hashes (SHA-2, SHA-3 and SHAKE), Poly1305 and
secure random bytes it is built on, and that is its only runtime
dependency.

## ✨ Highlights

|     | Feature                         | What you get                                                                                                                                                 |
| :-: | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 🛡️  | **Authenticated encryption**    | AES-GCM, CCM, GCM-SIV, SIV, EAX, and OCB, and ChaCha20, XChaCha20, and XSalsa20 with Poly1305                                                                |
| 🔑  | **Keys and signatures**         | Agree on keys with X25519 or ECDH, and sign with Ed25519 or ECDSA, on P-256, P-384 and P-521, each tested against the Wycheproof vectors.                    |
| ⚛️  | **Post-quantum security**       | Share a secret with ML-KEM (Kyber) of FIPS 203, the hybrids X-Wing and MLKEM1024-P384 or FrodoKEM, and sign with ML-DSA of FIPS 204 or SLH-DSA of FIPS 205.  |
| 🧪  | **Tested against standards**    | Known answers from the RFCs, NIST, and Wycheproof pass on the VM, node, and wasm, and the tests cover every line of the library.                             |
| ⚡  | **Fast**                        | Outperforms `PointyCastle`, `cryptography` and `pqcrypto` in nearly every benchmark. See the [benchmark results](#-benchmarks) for comparisons by algorithm. |
| 🌍  | **Runs on every Dart platform** | Pure Dart with no native code or FFI: runs on the VM, on Flutter mobile and desktop, and on the web via dart2js or dart2wasm.                                |
| 🔒  | **Secrets handled with care**   | `dispose()` zeroes a cipher's key, each call zeroes the secrets it made, and no error message quotes a key, nonce, or message.                               |
| 🌊  | **One-shot or streaming**       | Encrypt a buffer in one call or pipe a `Stream<List<int>>` through any cipher; `sealer` and `opener` check large data chunk by chunk.                        |
| 🧱  | **Broad AES coverage**          | Choose from seventeen AES modes, including KW and KWP to wrap keys, XTS for storage, and FF1 for format-preserving encryption, plus CMAC tags.               |

## 📦 Install

```sh
dart pub add cipherlib
```

One import gives every algorithm:

```dart
import 'package:cipherlib/cipherlib.dart';
```

Three optional companions come with it: `codecs` for hex, base64 and UTF-8
conversion, `random` for secure keys and nonces, and `hashlib` itself for
hashes, MACs and key derivation, such as Argon2 for passwords and HKDF.

```dart
import 'package:cipherlib/codecs.dart'; // toHex, toBase64, toUtf8 and back
import 'package:cipherlib/hashlib.dart'; // argon2id, hkdf, sha256 and more
import 'package:cipherlib/random.dart'; // randomBytes
```

Full API reference:
[cipherlib library](https://pub.dev/documentation/cipherlib/latest/cipherlib/cipherlib-library.html).

## ⚡ Quickstart

Encrypt and decrypt a message in a few lines. XChaCha20-Poly1305 is the
cipher to start with: it encrypts and detects any change in one step, and
its 24-byte nonce is long enough to pick at random for every message,
which `sealString` does for you.

<!-- file: example/xchacha20_poly1305_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 1. Make a 32-byte key once, and keep it secret: whoever has it can
  //    read every message
  final key = randomBytes(32);
  final cipher = XChaCha20Poly1305(key);

  // 2. Encrypt: a new random nonce is picked and stored in the box, with
  //    the encrypted text and a tag that detects any change
  final box = cipher.sealString('Meet me at 6');

  // 3. Decrypt: the tag is checked first, and a changed box throws an
  //    AuthenticationException
  print(cipher.openString(box)); // Meet me at 6

  // 4. When done, zero the cipher's copy of the key
  cipher.dispose();
}
```

The box is 40 bytes longer than the text: the 24-byte nonce in front and
the 16-byte tag at the end. Use one key for many messages and keep it
secret; the nonce needs no care. `seal` and `open` do the same for bytes.

## 🧭 Which one to use

| You want to                                   | Use                       |
| --------------------------------------------- | ------------------------- |
| Make a key from a password                    | `argon2id` from `hashlib` |
| Protect data with a master key                | `XChaCha20Poly1305(key)`  |
| Agree on a key with someone                   | `X25519()`                |
| Agree on a key that resists quantum computers | `XWing()`                 |
| Encrypt a message to a public key             | `HPKE(kem:, kdf:, aead:)` |
| Sign a message that anyone can check          | `Ed25519()`               |
| Sign a message that resists quantum computers | `MLDSA.dsa65()`           |
| Protect a bank account or card number         | `AES(key).ff1()`          |
| Protect the sectors of a disk                 | `AES.xts(key)`            |
| Encrypt a large file or stream                | `sealer()` and `opener()` |

The [Choosing a cipher][choosing-a-cipher] guide covers more.

## 📚 Guides

Start with the first three, then pick the task at hand. The
[guide index][guide-index] says what each one covers, and the
[API reference](https://pub.dev/documentation/cipherlib/latest/) groups
every symbol under the same topics.

| Section     | Guides                                                                                                                                                                                                                |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Get started | [Getting started][getting-started] · [Choosing a cipher][choosing-a-cipher] · [Authenticated encryption][authenticated-encryption]                                                                                    |
| How-to      | [Large data and files][large-data] · [Block cipher modes][block-cipher-modes] · [Stream ciphers][stream-ciphers] · [Key encapsulation][key-encapsulation] · [Signatures][signatures] · [Migrating to 0.10][migrating] |
| Advanced    | [Nonces and limits][nonces-and-limits] · [Secrets in memory][secrets-and-memory] · [The stream format][stream-format] · [Performance and platforms][performance-and-platforms]                                        |
| Contributor | [Architecture][architecture] · [Contributing][contributing] · [Testing][testing] · [Benchmarking][benchmarking]                                                                                                       |
| Reference   | [Vocabulary][vocabulary]                                                                                                                                                                                              |

## 🧬 Supported algorithms

### 🧱 Block ciphers

| Algorithm | Also known as | Public class and methods |          Source           |
| --------- | ------------- | ------------------------ | :-----------------------: |
| AES       | Rijndael      | `AES`                    | [NIST.FIPS.197][fips197]  |
| Blowfish  |               | `Blowfish`               | [Blowfish-1993][blowfish] |
| Twofish   |               | `Twofish`                |  [Twofish-1998][twofish]  |

AES supports 17 modes:

- `ECB` - Electronic Codebook
- `CBC` - Cipher Block Chaining
- `CTR` - Counter, also called SIC (Segmented Integer Counter)
- `GCM` - Galois/Counter Mode _(authenticated)_
- `CCM` - Counter with CBC-MAC _(authenticated)_
- `GCM-SIV` - Galois/Counter Mode with a synthetic IV _(authenticated)_
- `SIV` - Synthetic Initialization Vector, also called SIV-AES, AES-SIV-CMAC
  or deterministic AEAD, [RFC-5297][rfc5297] _(authenticated)_
- `EAX` - Counter mode with an OMAC (CMAC) tag, [EAX-2004][eax]
  _(authenticated)_
- `OCB` - Offset Codebook, also called OCB3, [RFC-7253][rfc7253]
  _(authenticated)_
- `KW` - Key Wrap, [RFC-3394][rfc3394] _(authenticated)_
- `KWP` - Key Wrap with Padding, [RFC-5649][rfc5649] _(authenticated)_
- `CFB` - Cipher Feedback
- `OFB` - Output Feedback
- `IGE` - Infinite Garble Extension
- `PCBC` - Propagating Cipher Block Chaining
- `XTS` - XEX Tweakable Block Cipher with Ciphertext Stealing (XTS-AES,
  [IEEE 1619][ieee1619])
- `FF1` - Format-preserving encryption (FPE),
  [NIST SP 800-38G][sp800-38g]

`AES(key).ff1(radix: 10)` encrypts a string of numerals into another of
the same length and radix, such as the middle digits of a card number.
Numerals are bytes below the radix, from 2 to 256; `ff1(alphabet: ...)`
encrypts text over the characters given instead. It is deterministic,
with a tweak in each call, and has no tag: nothing detects a changed
ciphertext. It refuses inputs with fewer than one million possible
values, the floor of the 2025 draft revision, since a small domain can be
read from a table of its few ciphertexts.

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

AES adds authenticated encryption in six modes:

- `AES(key).gcm()` and `AES(key).ccm()`: GCM is the mode most standards
  and services name, and CCM the one of WPA2 Wi-Fi and Bluetooth LE.
- `AES(key).gcmSiv()` ([RFC-8452][rfc8452]) is for keys whose nonces might
  repeat: a repeated nonce reveals only whether two messages, with their
  additional data, are the same. It takes a 16- or 32-byte key.
- `AES.siv(key)` ([RFC-5297][rfc5297], `AEAD_AES_SIV_CMAC_256`, `_384` and
  `_512`) resists a repeated nonce the same way. It takes a 32-, 48- or
  64-byte key, two AES keys, and puts the tag before the ciphertext. With
  `nonceSize: 0` it is deterministic: the same message and additional data
  always encrypt the same.
- `AES(key).eax()` ([EAX-2004][eax]) encrypts in counter mode and makes its
  tag with CMAC. Its nonce is 16 bytes by default, or any length a protocol
  fixes, and its tag 4 to 16 bytes. Keep its key for EAX alone: CMAC under
  the same key makes a tag for any message.
- `AES(key).ocb()` ([RFC-7253][rfc7253]), the AEAD that OpenPGP requires,
  encrypts and authenticates in one pass of AES. Its nonce is 15 bytes by
  default, or 1 to 15, and its tag 8 to 16 bytes. Keep its key for OCB
  alone: ECB, CTR or GCM under the same key can give away the offsets that
  let anyone swap blocks of a message unnoticed.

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
AES-CMAC-96 ([RFC-4494][rfc4494]) is `cmac(tagSize: 12)`. Keep its key for
CMAC alone: another mode under the same key, GCM included, can give away
the subkeys from which any tag follows.

### ⚛️ Post-quantum key encapsulation

| Algorithm      | Also known as         | Public class and methods |                              Source                              |
| -------------- | --------------------- | ------------------------ | :--------------------------------------------------------------: |
| ML-KEM         | Kyber, CRYSTALS-Kyber | `MLKEM`                  |                     [NIST.FIPS.203][fips203]                     |
| X-Wing         | MLKEM768-X25519       | `XWing`                  |         [draft-connolly-cfrg-xwing-kem-11][xwing-draft]          |
| MLKEM1024-P384 | ML-KEM-1024 + P-384   | `MLKEM1024P384`          | [draft-irtf-cfrg-concrete-hybrid-kems-04][concrete-hybrid-draft] |
| FrodoKEM       | eFrodoKEM             | `FrodoKEM`, `EFrodoKEM`  |          [draft-longa-cfrg-frodokem-04][frodokem-draft]          |

- `MLKEM.kem512()`, `MLKEM.kem768()`, and `MLKEM.kem1024()` provide key
  generation, encapsulation, and decapsulation, with optional deterministic key
  generation from a 64-byte seed. ML-KEM is CRYSTALS-Kyber as NIST
  standardized it: its keys and shared secrets differ from those of Kyber's
  round-3 submission, so the two do not interoperate.
- `XWing` is a hybrid KEM: ML-KEM-768 and X25519, whose secrets are hashed
  into one that stays safe while either holds. Its decapsulation key is a
  32-byte seed. It follows revision 11 of an Internet-Draft that may still
  change; the CFRG's MLKEM768-X25519 is the same KEM, and TLS's
  X25519MLKEM768 a different one.
- `MLKEM1024P384` is built the same way from ML-KEM-1024 and P-384, both at
  a higher security level, as revision 4 of the CFRG's concrete hybrid KEM
  draft defines it. Unlike X-Wing, `encaps` and `decaps` throw an
  `ArgumentError` for a P-384 half that is not a point on the curve, as the
  draft requires. TLS's SecP384r1MLKEM1024 is a different KEM.
- `FrodoKEM.aes640()` to `FrodoKEM.shake1344()` are the six sets of
  FrodoKEM, at security categories 1, 3 and 5, each with its matrix from
  AES-128 or from SHAKE128. It rests on plain Learning With Errors, with no
  ring or module structure, and pays for that caution in size and time: an
  encapsulation key of 9.6 to 21.5 kilobytes, and milliseconds an
  operation. The secret is 16, 24 or 32 bytes. `EFrodoKEM` has the same
  sets for a key pair used for one exchange only. Both follow revision 4
  of the Internet-Draft, which describes the FrodoKEM of ISO/IEC
  18033-2:2006/Amd 2.

### 🤝 Key agreement

| Algorithm                 | Also known as           | Public class and methods             |             Source             |
| ------------------------- | ----------------------- | ------------------------------------ | :----------------------------: |
| X25519                    | Curve25519              | `X25519`                             |      [RFC-7748][rfc7748]       |
| ECDH P-256                | secp256r1, prime256v1   | `ECDH.p256()`                        | [NIST.SP.800-56Ar3][sp800-56a] |
| ECDH P-384                | secp384r1               | `ECDH.p384()`                        | [NIST.SP.800-56Ar3][sp800-56a] |
| ECDH P-521                | secp521r1               | `ECDH.p521()`                        | [NIST.SP.800-56Ar3][sp800-56a] |
| ECDH secp256k1            | The curve of Bitcoin    | `ECDH.secp256k1()`                   |        [SEC 2 v2][sec2]        |
| ECDH brainpoolP256r1      | Brainpool, TLS group 26 | `ECDH.brainpoolP256r1()`             |      [RFC-5639][rfc5639]       |
| ECDH brainpoolP384r1      | Brainpool, TLS group 27 | `ECDH.brainpoolP384r1()`             |      [RFC-5639][rfc5639]       |
| ECDH brainpoolP512r1      | Brainpool, TLS group 28 | `ECDH.brainpoolP512r1()`             |      [RFC-5639][rfc5639]       |
| DH ffdhe2048 to ffdhe8192 | TLS finite-field groups | `DH.ffdhe2048()` to `DH.ffdhe8192()` |      [RFC-7919][rfc7919]       |
| DH modp2048 to modp8192   | MODP groups 14 to 18    | `DH.modp2048()` to `DH.modp8192()`   |      [RFC-3526][rfc3526]       |

- `X25519` makes key pairs of 32-byte keys, the public key of a private key,
  and the shared secret of a private key and the other side's public key. It
  refuses a public key of small order, whose shared secret is all zero.
- `ECDH.p256()`, `ECDH.p384()` and `ECDH.p521()` do the same on the NIST
  curves ([FIPS 186-5][fips186-5]), with private keys and secrets of 32, 48
  and 66 bytes, and public keys as SEC 1 points ([SEC 1 v2][sec1]): 65, 97
  and 133 bytes uncompressed, or 33, 49 and 67 compressed. Each refuses a
  public key that is not a point on its curve. A seed of 8 bytes more than a
  private key gives a key pair, as FIPS 186-5, appendix A.2.1, describes.
- `ECDH.secp256k1()` does the same on secp256k1, the curve of Bitcoin and
  Ethereum, with the sizes of P-256.
- `ECDH.brainpoolP256r1()`, `ECDH.brainpoolP384r1()` and
  `ECDH.brainpoolP512r1()` do the same on the Brainpool curves of
  [RFC-5639][rfc5639], which the German BSI recommends and European
  passports and identity cards use, with private keys and secrets of 32,
  48 and 64 bytes.
- `DH.ffdhe2048()` to `DH.ffdhe8192()` and `DH.modp2048()` to
  `DH.modp8192()` are Diffie-Hellman in the finite-field groups of 2048,
  3072, 4096, 6144 and 8192 bits that TLS, SSH and IKE name, with the same
  calls. A public key and a secret are as long as the prime, 256 to 1024
  bytes, and a private key is a short exponent of 29 to 50 bytes. Each
  refuses a public key that is not of the order of its group, as SP 800-56A
  requires. New designs use `X25519` or `ECDH`, which are far faster.
- `X25519` and `ECDH` read and write their keys in DER and PEM, as
  SubjectPublicKeyInfo ([RFC-5480][rfc5480], [RFC-8410][rfc8410]) and
  PKCS #8, with `publicKeyToPem`, `publicKeyFromPem`, `privateKeyToPem`,
  `privateKeyFromPem` and the same four for DER.

### 📬 Public-key encryption (HPKE)

| Algorithm | Also known as                | Public class and methods              |       Source        |
| --------- | ---------------------------- | ------------------------------------- | :-----------------: |
| HPKE      | Hybrid Public Key Encryption | `HPKE`, `HPKESender`, `HPKERecipient` | [RFC-9180][rfc9180] |

- `HPKE(kem:, kdf:, aead:)` encrypts messages to a public key: the
  encryption of MLS, TLS Encrypted Client Hello and Oblivious HTTP. A
  suite is a KEM (`HPKEKEM.x25519`, `p256`, `p384` or `p521`), a KDF
  (`HPKEKDF.sha256`, `sha384` or `sha512`) and a cipher
  (`HPKEAEAD.aes128gcm`, `aes256gcm`, `chacha20poly1305` or `exportOnly`),
  each with the `id` of its IANA registry.
- `seal` returns the encapsulated key `enc` and the cipher text of one
  message, which `open` takes with the private key. `sender` and
  `recipient` make a context for several messages in order, which also
  exports secrets with `export`.
- An `info` binds a context to its use and an `aad` is checked with each
  message. With a `psk` of 32 bytes or more and its `pskId`, a message
  also proves that its sender holds that key: the PSK mode.
- `keygen` makes a key pair, at random or by DeriveKeyPair from a seed.
  A public key that is not a point on its curve, or on X25519 a point of
  small order, is refused.
- It follows [RFC-9180][rfc9180] as its revision,
  [draft-ietf-hpke-hpke-06][hpke-bis], keeps it: the base and PSK modes.
  The Auth and AuthPSK modes, which the revision removes, are not
  included. None of its KEMs is safe against a quantum computer.

### ✉️ RSA encryption

| Algorithm  | Also known as                    | Public class and methods |       Source        |
| ---------- | -------------------------------- | ------------------------ | :-----------------: |
| RSAES-OAEP | RSA-OAEP, RSA-OAEP-256           | `RSAOAEP`                | [RFC-8017][rfc8017] |
| RSA-KEM    | RSASVE with KDF3 or KDF2, in CMS | `RSAKEM`                 | [RFC-9690][rfc9690] |

- `RSAOAEP(sha256)` encrypts a short message, such as the key of an AEAD, to
  an `RSAPublicKey`, and decrypts it with the `RSAPrivateKey`: up to 190
  bytes with a key of 2048 bits and SHA-256. The hash is SHA-256, SHA-384 or
  SHA-512, or SHA-1 for what still uses it, such as `RSA-OAEP` in JWE;
  `mgf1Hash` sets another hash for MGF1, and a `label` binds a ciphertext to
  its use. `decrypt` throws one `AuthenticationException` for any ciphertext
  it does not take, and does not say which check failed.
- `RSAKEM(sha256)` sends a random number below the modulus and derives the
  shared secret from it, with KDF3, or with KDF2 by `RSAKEM.kdf2`, and a
  secret of `secretSize` bytes, 32 by default. It has no padding to check.
  It takes key objects, so it is not a `KEMBase`.
- RSAES-PKCS1-v1_5 encryption is left out: decrypting it safely is not
  practical (the Bleichenbacher and Marvin attacks).
- No RSA scheme is safe against a quantum computer. New designs use
  `XWing` or `MLKEM`.

### ✍️ Signatures

| Algorithm             | Also known as                 | Public class and methods               |            Source            |
| --------------------- | ----------------------------- | -------------------------------------- | :--------------------------: |
| ECDSA P-256           | ES256, with SHA-256           | `ECDSA.p256()`                         | [NIST.FIPS.186-5][fips186-5] |
| ECDSA P-384           | ES384, with SHA-384           | `ECDSA.p384()`                         | [NIST.FIPS.186-5][fips186-5] |
| ECDSA P-521           | ES512, with SHA-512           | `ECDSA.p521()`                         | [NIST.FIPS.186-5][fips186-5] |
| ECDSA secp256k1       | ES256K, Bitcoin and Ethereum  | `ECDSA.secp256k1()`                    |       [SEC 2 v2][sec2]       |
| ECDSA brainpoolP256r1 | Brainpool, with SHA-256       | `ECDSA.brainpoolP256r1()`              |     [RFC-5639][rfc5639]      |
| ECDSA brainpoolP384r1 | Brainpool, with SHA-384       | `ECDSA.brainpoolP384r1()`              |     [RFC-5639][rfc5639]      |
| ECDSA brainpoolP512r1 | Brainpool, with SHA-512       | `ECDSA.brainpoolP512r1()`              |     [RFC-5639][rfc5639]      |
| Schnorr               | BIP 340, Taproot              | `Schnorr`                              |      [BIP-340][bip340]       |
| Ed25519               | EdDSA, Ed25519ctx             | `Ed25519`                              |     [RFC-8032][rfc8032]      |
| Ed25519ph             | Pre-hash Ed25519              | `Ed25519ph`                            |     [RFC-8032][rfc8032]      |
| ML-DSA                | Dilithium, CRYSTALS-Dilithium | `MLDSA`                                |   [NIST.FIPS.204][fips204]   |
| HashML-DSA            | Pre-hash ML-DSA               | `HashMLDSA`                            |   [NIST.FIPS.204][fips204]   |
| SLH-DSA               | SPHINCS+                      | `SLHDSA`                               |   [NIST.FIPS.205][fips205]   |
| LMS, HSS              | Leighton-Micali, verify only  | `LMS`, `HSS`                           |     [RFC-8554][rfc8554]      |
| XMSS, XMSS^MT         | eXtended Merkle, verify only  | `XMSS`, `XMSSMT`                       |     [RFC-8391][rfc8391]      |
| RSASSA-PSS            | PS256, PS384, PS512           | `RSAPSS`                               |     [RFC-8017][rfc8017]      |
| RSASSA-PKCS1-v1_5     | RS256, RS384, RS512           | `RSAPKCS1`                             |     [RFC-8017][rfc8017]      |
| RSA keys              | PKCS #1, PKCS #8, SPKI        | `RSA`, `RSAPrivateKey`, `RSAPublicKey` |     [RFC-8017][rfc8017]      |

- `Ed25519()` is EdDSA on edwards25519, the curve of X25519, as RFC 8032 and
  FIPS 186-5 define it: 32-byte keys and 64-byte signatures. A private key is
  the 32-byte seed of RFC 8032; `sign` and `publicKey` also take the 64 bytes
  of the seed and its public key that libsodium, Go and OpenSSH keep. Signing
  is deterministic, as both standards define it, and `deterministic: false`
  mixes 32 random bytes into the nonce. A context of 1 to 255 bytes makes
  Ed25519ctx, and `Ed25519ph()` signs the SHA-512 digest of a message, with
  `signDigest` and `verifyDigest` for a digest made elsewhere. `verify`
  follows libsodium: it refuses encodings that are not canonical and points
  of small order, and checks with the cofactor, so a signature from any
  signer that follows RFC 8032 verifies. It throws for a public key it
  refuses.
- `ECDSA.p256()`, `ECDSA.p384()` and `ECDSA.p521()` sign a message with a
  private key, and check the signature with the public key, on the same keys
  as `ECDH` on that curve, with SHA-256, SHA-384 and SHA-512. A signature is
  64, 96 or 132 bytes, r then s, or with `der: true` the DER encoding that
  X.509 and TLS use. Each signature takes a new nonce from the HMAC-DRBG of
  [RFC-6979][rfc6979], with random bytes added, so that neither a weak
  random generator nor a fault while signing gives the key away;
  `deterministic: true` leaves the random bytes out. `verify` returns `false`
  for any signature that does not verify, and throws for a public key that
  is not a point on the curve. `signDigest` and `verifyDigest` take a
  digest made elsewhere. With `recoverable: true` a signature ends in the
  recovery id of SEC 1, a byte from 0 to 3, and `recoverPublicKey` gives
  back the public key from the message and such a signature.
- `ECDSA.secp256k1()` is ECDSA with SHA-256 on the curve of Bitcoin and
  Ethereum, with the calls and options above. `sign` returns the signature
  with the lower s, the only one both networks take, and `lowS: true` makes
  `verify` refuse the other. With `signDigest` it signs Bitcoin's double
  SHA-256 or Ethereum's Keccak-256, and the recovery id is the one
  Ethereum adds 27 to ([example][secp256k1-example]).
- `ECDSA.brainpoolP256r1()`, `ECDSA.brainpoolP384r1()` and
  `ECDSA.brainpoolP512r1()` are ECDSA on the Brainpool curves, with
  SHA-256, SHA-384 and SHA-512 and the calls and options above. A
  signature is 64, 96 or 128 bytes, or DER.
- `Schnorr()` is the Schnorr signature of [BIP-340][bip340], as in
  Bitcoin's Taproot: a 32-byte public key, the x of a point alone, and a
  64-byte signature. Each signature takes 32 random bytes into its nonce,
  and `deterministic: true` leaves them out.
- `RSA.keygen()` makes an RSA key pair of 2048, 3072 (the default) or 4096
  bits with the public exponent 65537, as FIPS 186-5, appendix A.1.3, does.
  `RSAPrivateKey` and `RSAPublicKey` read and write keys in DER and PEM:
  PKCS #8 and SubjectPublicKeyInfo, the forms OpenSSL writes, and the older
  PKCS #1 forms. A key of 1024 to 8192 bits is checked once, when it is
  read, and a private key whose numbers do not fit together is refused.
  `dispose()` zeroes a private key.
- `ECDSA` and `Ed25519` keep keys as raw bytes, and read and write them
  in DER and PEM with `publicKeyToPem`, `publicKeyFromPem`,
  `privateKeyToPem`, `privateKeyFromPem` and the same four for DER:
  SubjectPublicKeyInfo ([RFC-5480][rfc5480], [RFC-8410][rfc8410]) and
  PKCS #8, the forms OpenSSL writes, and with `sec1: true` the older
  `EC PRIVATE KEY` of SEC 1. A key is checked as it is read: one of
  another algorithm or curve, a point off the curve, or a private key
  that holds another key's public key is refused. The
  [key encoding example][key-encoding-example] runs them.
- `RSAPSS(sha256)` and `RSAPKCS1(sha256)` sign and verify with those keys,
  with SHA-256, SHA-384 or SHA-512; a signature is as long as the modulus.
  RSASSA-PSS is the scheme for anything new: it takes a random salt as long
  as the digest, or of `saltLength` bytes, and MGF1 over the same hash.
  RSASSA-PKCS1-v1_5 is what most certificates and `RS256` still use;
  `verify` builds the one encoding a message has and compares the whole of
  it, and never reads the encoding inside a signature. `signDigest` and
  `verifyDigest` take a digest made elsewhere. SHA-1 verifies old signatures
  and does not sign.
- `MLDSA.dsa44()`, `MLDSA.dsa65()` and `MLDSA.dsa87()` sign and verify in the
  same calls, safe against a quantum computer, at security categories 2, 3
  and 5. Their keys and signatures are larger: ML-DSA-65 has 1952-byte public
  keys and 3309-byte signatures. A private key is the expanded form of FIPS
  204, and `keygen` takes the 32-byte seed it follows from, the compact form
  to store. `sign` and `verify` take a context of up to 255 bytes, which
  binds a signature to one use. Each signature mixes 32 random bytes into its
  mask, the hedged form FIPS 204 makes the default; `deterministic: true`
  leaves them out. ML-DSA is CRYSTALS-Dilithium as NIST standardized it: its
  signatures differ from those of Dilithium's round-3 submission.
- `HashMLDSA.dsa65(sha512)` is HashML-DSA, the pre-hash form of FIPS 204: it
  signs the digest of a message, with any of the twelve hashes NIST tests it
  with, and `signDigest` and `verifyDigest` take a digest made elsewhere, such
  as of a file hashed as it streams. Its signatures verify only as HashML-DSA
  with the same hash. FIPS 204 prefers pure ML-DSA, and a key pair that signs
  in only one of the two forms.
- `SLHDSA.sha2_128s()` to `SLHDSA.shake_256f()` are the twelve sets of
  SLH-DSA, the post-quantum signature whose security rests on its hash
  function alone: SHA-2 or SHAKE, at security categories 1, 3 and 5. An `s`
  set has the smaller signatures (7856 bytes at category 1) and signs slowly,
  an `f` set signs about twenty times faster with larger ones (17088
  bytes). Keys are small: a 32-byte public key at category 1. `sign` and
  `verify` take a context of up to 255 bytes, each signature mixes in fresh
  random bytes unless `deterministic: true`, and `keygen` takes a seed of
  `seedSize` bytes. SLH-DSA is SPHINCS+ as NIST standardized it: its
  signatures differ from those of the round-3 submission.
- `HSS` and `LMS` verify the stateful hash-based signatures of RFC 8554,
  which sign firmware and software updates (NIST SP 800-208, CNSA 2.0).
  `const HSS().verify(publicKey, message, signature)` reads the parameter
  sets from the key: up to 8 levels of trees of height 5 to 25, with
  Winternitz widths of 1 to 8 bits, on SHA-256, SHA-256/192, SHAKE256/256
  or SHAKE256/192 ([RFC 9858][rfc9858]). `LMS` takes a single tree without
  the level count in front. They do not sign or make keys: a private key
  is a state that must never sign twice, which belongs in a hardware
  module.
- `XMSS` and `XMSSMT` verify the other stateful hash-based signatures of
  NIST SP 800-208, those of [RFC 8391][rfc8391].
  `const XMSS().verify(publicKey, message, signature)` reads the parameter
  set from the key: a tree of height 10, 16 or 20 on SHA-256, SHA-256/192,
  SHAKE256/256 or SHAKE256/192. `XMSSMT` takes the keys of XMSS^MT: 2 to
  12 layers of trees, with a height of 20, 40 or 60 in all. Like `LMS`,
  they do not sign or make keys.

## 🍳 Recipes

Each recipe is a complete program from the [example folder][examples]:
copy it into a file and run it with `dart run`.

### Encrypt bytes, bound to their record

The associated data (`aad`) is not encrypted, but a box opens only with
the same bytes. Bind each box to where it belongs, such as its user or
record id, and a box copied elsewhere does not open. `toBase64` and
`fromBase64` turn a box into text and back.

<!-- file: example/associated_data_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final cipher = XChaCha20Poly1305(randomBytes(32));

  // 1. Encrypt any bytes, bound to the record they belong to: the record
  //    id is not encrypted, but the box opens only with the same id
  final photo = randomBytes(1000);
  final box = cipher.seal(photo, aad: toUtf8('user:1001'));

  // 2. Store the box as text, such as in a database column or JSON
  final stored = toBase64(box);

  // 3. The same id opens it
  final opened = cipher.open(fromBase64(stored), aad: toUtf8('user:1001'));
  print('opened ${opened.length} bytes');

  // 4. A box copied into another user's record does not open
  try {
    cipher.open(fromBase64(stored), aad: toUtf8('user:1002'));
  } on AuthenticationException {
    print('another record: refused');
  }
  cipher.dispose();
}
```

### Encrypt with AES

AES-GCM-SIV is the AES mode to pick: should a nonce ever repeat, it shows
only whether two messages are the same. It reads each message twice, so
it encrypts more slowly than AES-GCM. AES-GCM is the one most standards
and services name; the random 12-byte nonce that `seal` picks keeps it
safe for about 2^32 messages under one key.

<!-- file: example/aes_gcm_siv_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 1. Make an AES-256 key of 32 random bytes (16 bytes is AES-128)
  final aes = AES(randomBytes(32));

  // 2. AES-GCM-SIV: should a nonce ever repeat by mistake, it shows only
  //    whether two messages are the same, and nothing else
  final gcmSiv = aes.gcmSiv();
  final box = gcmSiv.sealString('Ship 3 units to dock 7');
  print(gcmSiv.openString(box)); // Ship 3 units to dock 7

  // 3. AES-GCM takes the same calls: use it where the other side requires
  //    it, and never let its nonce repeat
  final gcm = aes.gcm();
  print(gcm.openString(gcm.sealString('Ship 3 units to dock 7')));

  // 4. When done, zero the key and everything made from it
  aes.dispose();
}
```

### Encrypt a large file

Use `sealer()` to encrypt a file and `opener()` to decrypt it. Each
64 KiB chunk has its own tag.

<!-- file: example/sealer_example.dart -->

```dart
import 'dart:io';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final dir = Directory.systemTemp.createTempSync('cipherlib_');
  final plain = File('${dir.path}/backup.tar')
    ..writeAsBytesSync(randomBytes(200 * 1024));
  final sealed = File('${dir.path}/backup.tar.sealed');
  final opened = File('${dir.path}/backup.opened.tar');
  final cipher = XChaCha20Poly1305(randomBytes(32));

  // 1. Encrypt the file in 64 KiB chunks, each with its own tag.
  await plain.openRead().transform(cipher.sealer()).pipe(sealed.openWrite());

  // 2. Decrypt and check each chunk before writing it.
  // If the stream fails, close the output file and delete the partial copy.
  await sealed.openRead().transform(cipher.opener()).pipe(opened.openWrite());

  print('${plain.lengthSync()} bytes, sealed ${sealed.lengthSync()}, '
      'opened ${opened.lengthSync()}');
  cipher.dispose();
  dir.deleteSync(recursive: true);
}
```

One input event can produce several chunks in a single output list.
Read files incrementally to keep memory use small. See
[Large data and files](guides/large-data.md) and
[The stream format][stream-format].

### Encrypt with a password

A password is too short and too easy to guess to be a key. Argon2id, from
`hashlib` (re-exported as `package:cipherlib/hashlib.dart`), turns it into
a key, slowly on purpose. Store the salt beside the box. A wrong password
gives another key, and `openString` throws an `AuthenticationException`.
`Argon2Security.owasp` is OWASP's first setting: 46 MiB of memory and one
pass.

<!-- file: example/password_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show Argon2Security, argon2id;
import 'package:cipherlib/random.dart';

void main() {
  const password = 'correct horse battery staple';

  // 1. Make a new random salt for each password. It is not secret: store
  //    it beside the box
  final salt = randomBytes(16);

  // 2. Argon2id turns the password into a 32-byte key. It is slow and
  //    needs memory on purpose, so that guessing passwords is slow too
  final key = argon2id(toUtf8(password), salt,
      hashLength: 32, security: Argon2Security.owasp);

  // 3. Encrypt with the key
  final box = XChaCha20Poly1305(key.bytes).sealString('my diary');

  // 4. Later, the same password and salt give the same key again
  final again = argon2id(toUtf8(password), salt,
      hashLength: 32, security: Argon2Security.owasp);
  print(XChaCha20Poly1305(again.bytes).openString(box)); // my diary
}
```

### Agree on a key (X25519)

Two sides agree on a secret by sending each other only their public keys.

<!-- file: example/x25519_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  const x25519 = X25519();

  // 1. Alice and Bob each make a key pair, and send each other only the
  //    public key
  final alice = x25519.keygen();
  final bob = x25519.keygen();

  // 2. Each side combines its own private key with the other's public
  //    key, and both get the same secret
  final atAlice = x25519.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = x25519.sharedSecret(bob.privateKey, alice.publicKey);

  // 3. HKDF turns the secret into a cipher key, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  // 4. Now only Bob can read what Alice sends him
  final box = XChaCha20Poly1305(aliceKey).sealString('hello Bob');
  print(XChaCha20Poly1305(bobKey).openString(box)); // hello Bob
}
```

Each side must get the other's public key intact and from the right
party, such as signed or pinned: an attacker who swaps them in transit
reads every message. Where a standard names a NIST curve, `ECDH.p256()`,
`ECDH.p384()` and `ECDH.p521()` take the same calls
([example][ecdh-example]), and where a protocol still names a finite-field
group, so does `DH.ffdhe3072()` with its like ([example][dh-example]). None
of them is safe against a quantum computer;
the next recipe is.

### Agree on a key that resists quantum computers (X-Wing)

X-Wing pairs ML-KEM-768, also known as Kyber, with X25519, so its secret
holds while either one does. Alice publishes an encapsulation key, Bob
makes a secret and a cipher text from it, and Alice gets the same secret
from the cipher text.

<!-- file: example/xwing_example.dart -->

```dart
import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  const xwing = XWing();

  // 1. Alice keeps a 32-byte seed, her whole secret key, and publishes the
  //    encapsulation key made from it
  final seed = randomBytes(xwing.seedSize);
  final alice = xwing.keygen(seed: seed);

  // 2. Bob makes a shared secret and a cipher text from Alice's
  //    encapsulation key, and sends her the cipher text
  final bob = xwing.encaps(alice.encapsulationKey);

  // 3. Alice gets the same secret from the cipher text, with her seed
  final atAlice = xwing.decaps(seed, bob.cipherText);

  // 4. The secret is a 32-byte key, ready for a cipher
  final box = XChaCha20Poly1305(bob.sharedSecret.bytes).sealString('hi Alice');
  print(XChaCha20Poly1305(atAlice.bytes).openString(box)); // hi Alice
}
```

For a higher security level, `MLKEM1024P384()` takes the same calls, with
ML-KEM-1024 and P-384 ([example][mlkem1024p384-example]). Where a standard
names ML-KEM alone, `MLKEM.kem512()`, `MLKEM.kem768()` and
`MLKEM.kem1024()` take them too, but decapsulate with the full
`decapsulationKey` that `keygen` returns ([example][mlkem-example]), and so
does `FrodoKEM.aes976()` with its like, the most cautious of them
([example][frodokem-example]). All of
them refuse a changed ML-KEM or FrodoKEM cipher text without an error: the
two sides
just get different secrets. Compare shared secrets with `isEqual`. For
distinct digests of equal length, it reads every byte even after a
mismatch. Dart runtimes do not guarantee constant execution time.

Where a protocol asks for RSA, `RSAOAEP(sha256)` encrypts a key to an
`RSAPublicKey`, and `RSAKEM(sha256)` is the KEM on RSA keys
([example][rsa-encryption-example]).

### Encrypt to a public key (HPKE)

HPKE does the key agreement, the key derivation and the encryption in one
call: Alice needs only Bob's public key to send him a message.

<!-- file: example/hpke_example.dart -->

```dart
import 'dart:convert';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A suite is three choices that both sides share
  const hpke = HPKE(
    kem: HPKEKEM.x25519,
    kdf: HPKEKDF.sha256,
    aead: HPKEAEAD.chacha20poly1305,
  );
  print(hpke.name);

  // 1. Bob makes a key pair and publishes the public key
  final bob = hpke.keygen();
  print('Bob publishes a public key of ${bob.publicKey.length} bytes');

  // 2. Alice seals a message to Bob's public key, and sends him both
  //    parts. The info binds the message to its use.
  final info = utf8.encode('example.com mail v1');
  final message = utf8.encode('hello Bob');
  final sealed = hpke.seal(bob.publicKey, message, info: info);
  print('Alice sends an encapsulated key of ${sealed.enc.length} bytes');
  print('  and a cipher text of ${sealed.cipherText.length} bytes');

  // 3. Bob opens it with his private key
  final opened = hpke.open(
    sealed.enc,
    bob.privateKey,
    sealed.cipherText,
    info: info,
  );
  print('Bob opens it: ${utf8.decode(opened)}'); // hello Bob

  // 4. Another info, another key or a changed byte opens nothing
  try {
    hpke.open(sealed.enc, bob.privateKey, sealed.cipherText);
  } on AuthenticationException {
    print('  without the info: refused');
  }

  // 5. For several messages, each side keeps a context. Alice sends `enc`
  //    once, and Bob opens the messages in the order she sealed them.
  final alice = hpke.sender(bob.publicKey, info: info);
  final first = alice.seal(utf8.encode('one'));
  final second = alice.seal(utf8.encode('two'), aad: [2]);

  final atBob = hpke.recipient(alice.enc, bob.privateKey, info: info);
  print('A context of several messages');
  try {
    atBob.open(second, aad: [2]);
  } on AuthenticationException {
    print('  the second message first: refused');
  }
  print('  the first: ${utf8.decode(atBob.open(first))}'); // one
  print('  the second: ${utf8.decode(atBob.open(second, aad: [2]))}'); // two

  // 6. Both sides can also derive the same secrets for other uses
  final a = alice.export(utf8.encode('session id'), 16);
  final b = atBob.export(utf8.encode('session id'), 16);
  print('  an exported secret: ${a.hex()}');
  print('  the same at Bob: ${a.isEqual(b)}'); // true

  alice.dispose();
  atBob.dispose();

  // 7. Anyone can seal to a public key. With a pre-shared key of 32 random
  //    bytes or more, a message also proves that its sender holds that key.
  final psk = randomBytes(32);
  final pskId = utf8.encode('key 7');
  final proven = hpke.seal(
    bob.publicKey,
    message,
    psk: psk,
    pskId: pskId,
  );
  final checked = hpke.open(
    proven.enc,
    bob.privateKey,
    proven.cipherText,
    psk: psk,
    pskId: pskId,
  );
  print('With a pre-shared key: ${utf8.decode(checked)}'); // hello Bob
  try {
    hpke.open(proven.enc, bob.privateKey, proven.cipherText);
  } on AuthenticationException {
    print('  without the key: refused');
  }
}
```

Anyone can seal to a public key, so a message says nothing about who sent
it: sign it, or give both sides a pre-shared key with `psk` and `pskId`.
The [Key encapsulation][key-encapsulation] guide covers the suites, the
contexts and what HPKE leaves to the protocol.

### Sign a message (ECDSA)

The signer keeps a private key and publishes the public key. Anyone with
the public key can check that a message comes from the signer, unchanged,
but cannot sign one.

<!-- file: example/ecdsa_example.dart -->

```dart
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

void main() {
  const ecdsa = ECDSA.p384();

  // 1. The signer makes a key pair once, keeps the private key secret,
  //    and publishes the public key
  final keys = ecdsa.keygen();

  // 2. The signer signs a message: 96 bytes, r then s
  final message = toUtf8('Pay 100 to Bob');
  final signature = ecdsa.sign(keys.privateKey, message);
  print('${ecdsa.name}, a ${signature.length}-byte signature');

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged
  final ok = ecdsa.verify(keys.publicKey, message, signature);
  print('  the message verifies: $ok'); // true

  // 4. A changed message fails, as does a changed signature
  final changed = toUtf8('Pay 900 to Bob');
  final forged = ecdsa.verify(keys.publicKey, changed, signature);
  print('  a changed message verifies: $forged'); // false
  final flipped = Uint8List.fromList(signature)..[0] ^= 1;
  final broken = ecdsa.verify(keys.publicKey, message, flipped);
  print('  a changed signature verifies: $broken'); // false

  // 5. Where X.509, TLS or OpenSSL reads the signature, sign in DER
  const der = ECDSA.p384(der: true);
  final encoded = der.sign(keys.privateKey, message);
  print('DER, a ${encoded.length}-byte signature');
  final okDer = der.verify(keys.publicKey, message, encoded);
  print('  the message verifies: $okDer'); // true

  // 6. P-256 with SHA-256 (ES256 in JOSE and WebAuthn) and P-521 with
  //    SHA-512 take the same calls, each with keys of its own curve
  for (final curve in const [ECDSA.p256(), ECDSA.p521()]) {
    final pair = curve.keygen();
    final sig = curve.sign(pair.privateKey, message);
    final good = curve.verify(pair.publicKey, message, sig);
    print('${curve.name}, a ${sig.length}-byte signature');
    print('  the message verifies: $good'); // true
  }
}
```

The public key must reach whoever checks intact and from the signer, such
as pinned in an app. `Ed25519()` takes the same calls, with 32-byte keys
and 64-byte signatures ([example][ed25519-example]). For a signature that a
quantum computer cannot forge, `MLDSA.dsa65()` takes them too, with a
context to bind it to one use ([example][mldsa-example]), and so does
`SLHDSA.sha2_128f()`, which rests on SHA-256 alone
([example][slhdsa-example]). `HSS()` verifies the hash-based signatures
of firmware updates, and does not sign ([example][lms-example]), and
`XMSS()` verifies those of RFC 8391 ([example][xmss-example]). Where a
protocol asks for RSA, `RSAPSS(sha256)`
signs with an `RSAPrivateKey` and verifies with its `RSAPublicKey`
([example][rsa-signature-example]). The
[Signatures][signatures] guide covers the forms, keys and nonces.

### More examples

The [example folder][examples] has a program for every algorithm, such as
AES-SIV lookups, AES key wrap, AES-CMAC, AES-CBC and raw ChaCha20, and
[`showcase_example.dart`][showcase-example] prints the tour in the picture
at the top.

## 🔐 Security notes

- **Never reuse a `(key, nonce)` pair.** Two messages under one key and
  nonce give away both messages in the stream ciphers, AES-CTR, AES-GCM,
  AES-CCM, AES-EAX and the Poly1305 AEADs. With AES-GCM anyone can then
  forge tags under the key, and with the Poly1305 AEADs under that nonce.
  With AES-OCB it shows how the two messages relate and makes forging tags
  under the key trivial. `seal` picks a random nonce for every message: a
  24-byte one, as in XChaCha20-Poly1305, is safe for any practical number
  of messages, and a 12-byte one for about 2^32 under one key. AES-GCM-SIV
  and AES-SIV are the exception: under a repeated nonce they reveal only
  whether two messages are the same.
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
  in constant time. AES-FF1 also divides numbers made from the message,
  which on many CPUs takes longer for some values. ChaCha20 and Salsa20 use
  no tables. Weigh the deployment environment before using them where
  timing side channels matter.
- **Key exchange and signatures are not guaranteed constant-time either.**
  ML-KEM, FrodoKEM, ML-DSA, SLH-DSA, X-Wing, X25519 and Ed25519 signing
  follow the
  constant-time structure of their reference implementations, and the
  curve code of ECDH, ECDSA, HPKE and MLKEM1024-P384 makes no branch or memory
  access that depends on a secret, but Dart runtimes (JIT, AOT, dart2js)
  cannot guarantee constant-time execution. Consider the deployment
  environment before using them in side-channel-sensitive settings.
- **Keys in memory.** Every cipher keeps a copy of its key until
  `dispose()` zeroes it, and each call zeroes what it made for itself. The
  garbage collector may still leave copies, and a `String` cannot be
  zeroed. See [Secrets in memory][secrets-and-memory].
- **A decrypted stream is whole only at its end.** The output of `opener`
  is whole only once the stream ends without an exception.
  `unverifiedDecryptor` gives out bytes before it checks the tag: use none
  of them until it ends without an exception.

<!-- file: BENCHMARK.md -->
## 🚀 Benchmarks

### Libraries

- **Cipherlib** : https://pub.dev/packages/cipherlib
- **PointyCastle** : https://pub.dev/packages/pointycastle
- **Cryptography** : https://pub.dev/packages/cryptography
- **PQCrypto** : https://pub.dev/packages/pqcrypto

> RSA signing, decryption and decapsulation in cipherlib run in a time that does not depend on the key, with blinding and a check of the result against the public key. PointyCastle calls `BigInt.modPow`, whose time depends on the key and the input, and does neither.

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
    <td><code>████████████████</code> <br> <small><b>2.17 GB/s</b> ±5.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.25 GB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>575 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>329 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>80.9 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>85.6 MB/s ±0.8% &#128315;3.85x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>75.8 MB/s ±1.9% &#128315;4.33x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±3.4% &#128315;5.23x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>41.7 MB/s ±0.8% &#128315;7.9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>40 MB/s ±3.7% &#128315;8.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>12.3 MB/s ±9.2% &#128315;6.59x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>238 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>212 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.7 MB/s ±0.5% &#128315;6.31x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.4 MB/s ±3.3% &#128315;6.55x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>7.51 MB/s ±2.3% &#128315;4.8x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>29.4 MB/s ±1.8% &#128315;8.08x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.5 MB/s ±2.6% &#128315;7.72x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.25 MB/s ±4.2% &#128315;5.76x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>330 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>310 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>57 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>86 MB/s ±0.9% &#128315;3.84x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>72.8 MB/s ±1.5% &#128315;4.26x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>12.4 MB/s ±3.1% &#128315;4.59x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>237 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>205 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.2 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.7 MB/s ±0.5% &#128315;6.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.4 MB/s ±2.6% &#128315;6.51x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.08 MB/s ±2.9% &#128315;4.97x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>316 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>320 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±1.2% &#128315;10.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±2% &#128315;10.64x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.1 MB/s ±1.8% &#128315;9.7x</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>313 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>303 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>66.2 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.7 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 5.03x slower (12 cells) · PointyCastle 8.19x slower (9 cells)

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
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>89.3 MB/s</b> ±10.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>23.3 MB/s</b> ±4.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.8 MB/s ±0.7% &#128315;5.57x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>30.2 MB/s ±2.8% &#128315;2.95x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.81 MB/s ±1.5% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.39 MB/s ±0.6% &#128315;75.39x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.35 MB/s ±0.2% &#128315;66.26x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>972 kB/s ±1.3% &#128315;23.96x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>93.3 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>82.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.5 MB/s ±0.7% &#128315;5.05x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>29.1 MB/s ±3.2% &#128315;2.82x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.38 MB/s ±1.6% &#128315;2.99x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.38 MB/s ±0.5% &#128315;67.73x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.32 MB/s ±1.3% &#128315;62.42x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>953 kB/s ±1.2% &#128315;23.14x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>87.3 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.9 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±0.5% &#128315;4.75x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>28.1 MB/s ±2.2% &#128315;2.75x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7 MB/s ±1.7% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.37 MB/s ±0.1% &#128315;63.8x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.32 MB/s ±0.6% &#128315;58.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 kB/s ±1.6% &#128315;22.57x</small></td>
  </tr>
  <tr>
    <td>AES-128 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>101 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>84.3 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>14.9 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>83.6 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.4 MB/s</b> ±3.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>174 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.8 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████████████░░░</code> <br> <small>154 MB/s ±0.4% &#128315;1.2x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>116 MB/s ±1.8% &#128315;1.5x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>12.7 MB/s ±1.4% &#128315;2.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.6 MB/s ±0.6% &#128315;8.56x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.3 MB/s ±2% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4 MB/s ±1.1% &#128315;9.47x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>152 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>141 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.7 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>134 MB/s ±0.5% &#128315;1.14x</small></td>
    <td><code>████████████░░░░</code> <br> <small>101 MB/s ±1.4% &#128315;1.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>11.3 MB/s ±1.9% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.9 MB/s ±1.4% &#128315;8.05x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.8 MB/s ±1.6% &#128315;8.35x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.62 MB/s ±1.6% &#128315;9.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>137 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.2 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>118 MB/s ±0.4% &#128315;1.16x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>90.3 MB/s ±1.8% &#128315;1.41x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>10.5 MB/s ±2.1% &#128315;2.87x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.7 MB/s ±0.5% &#128315;8.2x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15 MB/s ±1.7% &#128315;8.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.33 MB/s ±1.4% &#128315;9.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>103 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>92.8 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.6 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.5 MB/s ±1.2% &#128315;9.75x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.43 MB/s ±1.7% &#128315;9.84x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.06 MB/s ±2.5% &#128315;13.38x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>82.9 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>74.5 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.1 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.21 MB/s ±1.5% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.22 MB/s ±2.7% &#128315;9.05x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.84 MB/s ±3.9% &#128315;13.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.1 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.6 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.3 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.17 MB/s ±1.7% &#128315;8.95x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.37 MB/s ±2% &#128315;9.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.68 MB/s ±2.6% &#128315;13.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>97.4 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>93.9 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>59.2 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 kB/s ±9.4% &#128315;835.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.3 MB/s ±1.6% &#128315;9.11x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.75 MB/s ±1.8% &#128315;12.47x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78.7 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>75.9 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>50.1 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 kB/s ±9.9% &#128315;675.22x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.98 MB/s ±2.1% &#128315;8.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.35 MB/s ±2.6% &#128315;11.51x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>70.4 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>69.2 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>46.2 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>115 kB/s ±9.8% &#128315;610.14x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.99 MB/s ±1.9% &#128315;8.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.05 MB/s ±1.3% &#128315;11.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>98.3 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.1 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.4 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.2 MB/s ±1.4% &#128315;8.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.8 MB/s ±1.2% &#128315;8.83x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.81 MB/s ±1.3% &#128315;12.57x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78.9 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.9 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>51.5 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.73 MB/s ±2.1% &#128315;8.11x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.41 MB/s ±1.5% &#128315;8.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.42 MB/s ±2.5% &#128315;11.65x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>71.2 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>70 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>47.4 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.6 MB/s ±1.5% &#128315;8.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.33 MB/s ±2.3% &#128315;8.41x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.1 MB/s ±1.8% &#128315;11.58x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>199 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>68.6 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>63.3 MB/s ±0.7% &#128315;3.15x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>52.7 MB/s ±2.3% &#128315;3.63x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.4 MB/s ±1.9% &#128315;8.16x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.5 MB/s ±3.4% &#128315;9.71x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.6 MB/s ±4% &#128315;9.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.43 MB/s ±2.1% &#128315;9.22x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>159 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>153 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65 MB/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>60 MB/s ±1% &#128315;2.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>50.7 MB/s ±2% &#128315;3.02x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.15 MB/s ±1.9% &#128315;7.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.2 MB/s ±2.9% &#128315;8.77x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.4 MB/s ±3.5% &#128315;8.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.84 MB/s ±1.3% &#128315;9.5x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>144 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>138 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.1 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>56.4 MB/s ±1% &#128315;2.55x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>47.6 MB/s ±2.5% &#128315;2.9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.78 MB/s ±2% &#128315;7.73x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.1 MB/s ±3.5% &#128315;8.96x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±4.3% &#128315;8.94x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.33 MB/s ±2% &#128315;9.5x</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>38.7 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>140 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>29.9 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>188 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>177 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39.4 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>23.4 MB/s ±1.4% &#128315;8.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.7 MB/s ±1.3% &#128315;8.54x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.18 MB/s ±1.3% &#128315;9.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>154 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>34.9 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.2 MB/s ±1.2% &#128315;7.63x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.9 MB/s ±1.3% &#128315;7.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.77 MB/s ±1.8% &#128315;9.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>139 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>129 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.8 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.7 MB/s ±1.7% &#128315;7.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.8 MB/s ±2.2% &#128315;8.16x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.42 MB/s ±2.5% &#128315;9.01x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>173 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>41.8 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.4 MB/s ±2.4% &#128315;9.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.3 MB/s ±1.7% &#128315;10.01x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3.84 MB/s ±1.8% &#128315;10.89x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>141 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36.5 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.2 MB/s ±0.9% &#128315;8.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±1.6% &#128315;9.12x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.52 MB/s ±1.5% &#128315;10.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>136 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>127 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.1 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±1.2% &#128315;8.8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>13.9 MB/s ±1.9% &#128315;9.13x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.23 MB/s ±1.8% &#128315;10.25x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>176 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.6 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>136 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.6 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>75.9 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.2 MB/s ±1.1% &#128315;9.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.9 MB/s ±2.1% &#128315;9.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>6.99 MB/s ±1.2% &#128315;10.85x</small></td>
  </tr>
  <tr>
    <td>AES-256 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>154 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>61.6 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>104 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>91.5 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.7 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.6 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65.6 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.1 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>103 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>88.8 MB/s</b> ±4.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.1 MB/s</b> ±3.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.7 MB/s ±1.9% &#128315;9.6x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.44 MB/s ±2.7% &#128315;11.93x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>719 kB/s ±7.5% &#128315;26.6x</small></td>
  </tr>
  <tr>
    <td>AES-256 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>64.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.3 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>181 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>156 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>25.8 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>115 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.7 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 2.91x slower (27 cells) · PointyCastle 13.57x slower (78 cells)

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
    <td><code>████████████████</code> <br> <small><b>480 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>451 kops/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>480 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>447 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>351 kops/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>330 kops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>350 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>329 kops/s</b> ±1.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Format-Preserving Encryption

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Encrypt</th>
    <th>Decrypt</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>AES-128 / FF1 / 6 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>933 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>937 kops/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>904 kops/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>905 kops/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.57 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.55 kops/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 6 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>708 kops/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>716 kops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>691 kops/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>692 kops/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.39 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.38 kops/s</b> ±0.3% &#127775;</small></td>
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
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.5 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.9 kB/s ±8.1% &#128315;2780.69x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.66 MB/s ±1.7% &#128315;3.29x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±1.7% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.7 kB/s ±7.3% &#128315;2767.59x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.68 MB/s ±2% &#128315;3.28x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.9% &#128315;3.27x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55 kB/s ±10.4% &#128315;2730.3x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.61 MB/s ±2% &#128315;3.29x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±2.1% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>147 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>111 kB/s ±11.2% &#128315;1323.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.45 MB/s ±0.9% &#128315;3.36x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>328 kB/s ±1.3% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.1% &#128315;1363.82x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.42 MB/s ±1.5% &#128315;3.34x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.4% &#128315;3.27x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.3 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>108 kB/s ±10.5% &#128315;1353.96x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.47 MB/s ±1.4% &#128315;3.34x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±1.9% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>42 MB/s ±6% &#128315;3.56x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±1% &#128315;3.33x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.6% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.3 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>41.9 MB/s ±5.8% &#128315;3.59x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±1.4% &#128315;3.32x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±2% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>42.2 MB/s ±5.9% &#128315;3.57x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.47 MB/s ±1.9% &#128315;3.32x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.6% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>204 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>131 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.4 MB/s</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>52.9 kB/s ±7.3% &#128315;3843.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>39.3 MB/s ±2.8% &#128315;3.33x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.52 MB/s ±1.9% &#128315;2.3x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>116 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.96 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.3 kB/s ±7.9% &#128315;3769.21x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>37 MB/s ±3.3% &#128315;3.15x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.65 MB/s ±2.1% &#128315;2.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>202 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>109 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.78 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.2 kB/s ±6.7% &#128315;3802.33x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.5 MB/s ±1.9% &#128315;3.16x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.02 MB/s ±1.9% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±3.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 MB/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.2% &#128315;1791.12x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36 MB/s ±3.2% &#128315;3.45x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.37 MB/s ±1.7% &#128315;2.32x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>113 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.9 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.3% &#128315;1783.56x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.1 MB/s ±1.1% &#128315;3.3x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.56 MB/s ±1.2% &#128315;2.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.77 MB/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7% &#128315;1785.27x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>32.3 MB/s ±1.5% &#128315;3.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.97 MB/s ±1.3% &#128315;2.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>122 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±0.6% &#128315;4.07x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>35.4 MB/s ±0.6% &#128315;3.44x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.33 MB/s ±1.2% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>110 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.86 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.2 MB/s ±1% &#128315;4.1x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>33.4 MB/s ±0.4% &#128315;3.31x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.54 MB/s ±1.2% &#128315;2.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.62 MB/s</b> ±6.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±0.7% &#128315;4.08x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>31.4 MB/s ±1.1% &#128315;3.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.92 MB/s ±1.4% &#128315;2.26x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 13.4x slower (54 cells)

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
    <td><code>████████████████</code> <br> <small><b>41.2 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36.4 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>26.8 kops/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3.21 kops/s ±2.9% &#128315;12.84x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3 kops/s ±2% &#128315;12.16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.36 kops/s ±1% &#128315;11.34x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>27.3 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>23.9 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>18.1 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.91 kops/s ±1.2% &#128315;14.29x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.75 kops/s ±1.9% &#128315;13.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 kops/s ±1.6% &#128315;12.6x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>17.9 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.2 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.18 kops/s ±1.7% &#128315;15.15x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.1 kops/s ±5.7% &#128315;14.7x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>941 ops/s ±1.5% &#128315;13.45x</small></td>
  </tr>
  <tr>
    <td>X-Wing</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.24 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.33 kops/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>MLKEM1024-P384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>3.84 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>963 ops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>899 ops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-640-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>258 ops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>242 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>241 ops/s</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-640-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>319 ops/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>295 ops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>294 ops/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-976-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>114 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-976-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>143 ops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>133 ops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>132 ops/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-1344-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>61.1 ops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>57.6 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>58 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-1344-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>79 ops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>73.6 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.4 ops/s</b> ±1.9% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** pqcrypto 13.3x slower (9 cells)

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
    <td><code>████████████████</code> <br> <small><b>39.6 kops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>14.9 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.14 kops/s ±2% &#128315;18.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.14 kops/s ±2.1% &#128315;6.97x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.8 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.45 kops/s</b> ±9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>293 ops/s ±1.3% &#128315;47.23x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>297 ops/s ±5.3% &#128315;11.63x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.14 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.34 kops/s</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1% &#128315;45.16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1.1% &#128315;11.75x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-521</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.04 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>526 ops/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55.8 ops/s ±0.6% &#128315;36.59x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>54.8 ops/s ±0.6% &#128315;9.58x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.5 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.79 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>275 ops/s ±0.4% &#128315;52.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>284 ops/s ±0.2% &#128315;16.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP256r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>9.67 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.46 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>270 ops/s ±1.2% &#128315;35.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>278 ops/s ±0.3% &#128315;8.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP384r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.98 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>747 ops/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>110 ops/s ±1.9% &#128315;27.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>109 ops/s ±0.7% &#128315;6.83x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP512r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.26 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>319 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>54.3 ops/s ±1.6% &#128315;23.18x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>54.5 ops/s ±1.9% &#128315;5.85x</small></td>
  </tr>
  <tr>
    <td>DH ffdhe2048</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.42 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>894 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>DH ffdhe3072</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>549 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>353 ops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>DH ffdhe4096</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>265 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>175 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 18.86x slower (14 cells)

### HPKE

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Seal 1 KiB</th>
    <th>Open 1 KiB</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>HPKE X25519 / SHA-256 / ChaCha20Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>33.4 kops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.18 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.55 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-256 / SHA-256 / AES-128-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.3 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.57 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.61 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-384 / SHA-384 / AES-256-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.62 kops/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>929 ops/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>939 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-521 / SHA-512 / AES-256-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.98 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>399 ops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>385 ops/s</b> ±7.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Signatures

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Sign</th>
    <th>Verify</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">ECDSA P-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.9 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.4 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.97 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>294 ops/s ±0.7% &#128315;47.39x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>288 ops/s ±1.1% &#128315;36.13x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>193 ops/s ±1.1% &#128315;15.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.07 kops/s</b> ±3.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.96 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 kops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>113 ops/s ±3.1% &#128315;44.99x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>106 ops/s ±1.5% &#128315;37.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>73.9 ops/s ±1.6% &#128315;14.95x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA P-521</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.03 kops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.56 kops/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>430 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55.7 ops/s ±1% &#128315;36.38x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>52.1 ops/s ±5.4% &#128315;30.01x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>36.7 ops/s ±1.7% &#128315;11.71x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.5 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.92 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>277 ops/s ±0.2% &#128315;52.49x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>272 ops/s ±0.3% &#128315;39.67x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>181 ops/s ±2.9% &#128315;21.62x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP256r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>9.59 kops/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.45 kops/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.04 kops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>269 ops/s ±1.6% &#128315;35.63x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>269 ops/s ±1.8% &#128315;27.73x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>182 ops/s ±1.7% &#128315;11.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP384r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.97 kops/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.4 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>621 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>109 ops/s ±0.9% &#128315;27.14x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>104 ops/s ±1.9% &#128315;23.16x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>72.9 ops/s ±2.2% &#128315;8.51x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP512r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.27 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 kops/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>265 ops/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>54.7 ops/s ±2.2% &#128315;23.2x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>51.1 ops/s ±2.3% &#128315;20.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>36.2 ops/s ±2.1% &#128315;7.33x</small></td>
  </tr>
  <tr>
    <td>Schnorr secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.1 kops/s</b> ±6.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.1 kops/s</b> ±4.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.95 kops/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">Ed25519</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>39.5 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.9 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.2 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.17 kops/s ±0.3% &#128315;33.89x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>574 ops/s ±0.6% &#128315;36.48x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>548 ops/s ±0.4% &#128315;24.11x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-44</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14 kops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.54 kops/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>872 ops/s ±1.8% &#128315;16.03x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>282 ops/s ±1.2% &#128315;16.13x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>820 ops/s ±0.5% &#128315;15.48x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-65</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.07 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.28 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.74 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>494 ops/s ±0.3% &#128315;16.34x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>123 ops/s ±0.6% &#128315;18.56x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>486 ops/s ±0.3% &#128315;15.92x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-87</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.84 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.95 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.68 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>292 ops/s ±0.4% &#128315;16.61x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>99.7 ops/s ±0.3% &#128315;19.58x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>287 ops/s ±0.2% &#128315;16.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-44-with-SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.1 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.31 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>884 ops/s ±0.3% &#128315;16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>135 ops/s ±0.5% &#128315;17.14x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>820 ops/s ±0.2% &#128315;15.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-65-with-SHA-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.14 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.85 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.75 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>496 ops/s ±0.4% &#128315;16.42x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>161 ops/s ±0.3% &#128315;17.7x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>487 ops/s ±0.2% &#128315;15.89x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-87-with-SHA-512</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.91 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.99 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.68 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>293 ops/s ±0.4% &#128315;16.75x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>174 ops/s ±0.3% &#128315;17.21x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>286 ops/s ±0.3% &#128315;16.36x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHA2-128s</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>10.6 ops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.38 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.44 kops/s</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>1.76 ops/s ±1.8% &#128315;6.02x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>0.232 ops/s ±1.7% &#128315;5.94x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>247 ops/s ±2% &#128315;5.81x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHA2-128f</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>675 ops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.8 ops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>456 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1.6% &#128315;5.89x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>4.82 ops/s ±1.4% &#128315;5.97x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>77.8 ops/s ±1.8% &#128315;5.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHAKE-128s</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.11 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>0.937 ops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>965 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>0.381 ops/s ±1.1% &#128315;18.65x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>0.0506 ops/s ±0.8% &#128315;18.53x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53 ops/s ±0.5% &#128315;18.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHAKE-128f</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>457 ops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.6 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>329 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>24.8 ops/s ±1.6% &#128315;18.38x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.05 ops/s ±1.9% &#128315;18.63x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>17.9 ops/s ±1.5% &#128315;18.38x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 23.75x slower (21 cells) · pqcrypto 13.81x slower (30 cells)

### LMS Verification

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>W = 1</th>
    <th>W = 2</th>
    <th>W = 4</th>
    <th>W = 8</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>LMS SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>11.8 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.96 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>973 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHA-256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.7 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.51 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHAKE256/256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.3 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.43 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.7 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>416 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHAKE256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>11.7 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.49 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>559 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
</tbody>
</table>

### XMSS Verification

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>XMSS, h = 10</th>
    <th>XMSS, h = 20</th>
    <th>XMSS^MT, 20/2</th>
    <th>XMSS^MT, 60/12</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XMSS SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.73 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.37 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>845 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>132 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHA-256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.9 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.67 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>949 ops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>150 ops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHAKE256/256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.23 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>589 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.6 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHAKE256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.36 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.45 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>736 ops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 ops/s</b> ±0.4% &#127775;</small></td>
  </tr>
</tbody>
</table>

### RSA

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Sign</th>
    <th>Verify</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">RSA-2048 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>448 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>684 ops/s</b> ±0.6% &#128314;1.53x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>10.4 kops/s ±0.4% &#128315;1.52x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-2048 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>449 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>17 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>699 ops/s</b> ±0.4% &#128314;1.55x</small></td>
    <td><code>█████████████░░░</code> <br> <small>13.6 kops/s ±1% &#128315;1.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>147 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>7.52 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>236 ops/s</b> ±0.2% &#128314;1.6x</small></td>
    <td><code>████████████░░░░</code> <br> <small>5.79 kops/s ±0.3% &#128315;1.3x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>148 ops/s ±0.3%</small></td>
    <td><code>████████████████</code> <br> <small><b>7.91 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>238 ops/s</b> ±0.1% &#128314;1.61x</small></td>
    <td><code>██████████████░░</code> <br> <small>7.07 kops/s ±1% &#128315;1.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>64 ops/s ±0.5%</small></td>
    <td><code>████████████████</code> <br> <small><b>4.31 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>106 ops/s</b> ±0.2% &#128314;1.66x</small></td>
    <td><code>██████████████░░</code> <br> <small>3.7 kops/s ±0.6% &#128315;1.16x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>63.5 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>4.49 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.1% &#128314;1.68x</small></td>
    <td><code>████████████████</code> <br> <small>4.41 kops/s ±0.9% &#128315;1.02x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 1.15x faster (12 cells)

### RSA Encryption

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Encrypt</th>
    <th>Decrypt</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">RSA-2048 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.7 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>446 ops/s ±0.2%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███████████░░░░░</code> <br> <small>10.5 kops/s ±0.3% &#128315;1.49x</small></td>
    <td><code>████████████████</code> <br> <small><b>688 ops/s</b> ±0.1% &#128314;1.54x</small></td>
  </tr>
  <tr>
    <td>RSA-2048 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.48 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>148 ops/s ±0.3%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████░░░░</code> <br> <small>5.6 kops/s ±0.4% &#128315;1.34x</small></td>
    <td><code>████████████████</code> <br> <small><b>236 ops/s</b> ±0.2% &#128314;1.6x</small></td>
  </tr>
  <tr>
    <td>RSA-3072 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.28 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>148 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.29 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>63.8 ops/s ±0.6%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████████████░░░</code> <br> <small>3.59 kops/s ±0.4% &#128315;1.19x</small></td>
    <td><code>████████████████</code> <br> <small><b>105 ops/s</b> ±0.6% &#128314;1.65x</small></td>
  </tr>
  <tr>
    <td>RSA-4096 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.22 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>63.7 ops/s</b> ±0.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 1.09x faster (6 cells)

> Measured on 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.4 (stable) (Tue Dec 15 00:00:34 2026 -0800) on "windows_x64", AOT; peak memory 63.8 MiB
<!-- end BENCHMARK.md -->

## 📄 License

BSD 3-Clause License. See the [LICENSE](LICENSE) file for details. Issues and
contributions are welcome at
[github.com/bitanon/cipherlib](https://github.com/bitanon/cipherlib).

[showcase-example]: https://github.com/bitanon/cipherlib/blob/main/example/showcase_example.dart
[examples]: https://github.com/bitanon/cipherlib/tree/main/example
[mlkem-example]: https://github.com/bitanon/cipherlib/blob/main/example/mlkem_example.dart
[mlkem1024p384-example]: https://github.com/bitanon/cipherlib/blob/main/example/mlkem1024p384_example.dart
[frodokem-example]: https://github.com/bitanon/cipherlib/blob/main/example/frodokem_example.dart
[ecdh-example]: https://github.com/bitanon/cipherlib/blob/main/example/ecdh_example.dart
[dh-example]: https://github.com/bitanon/cipherlib/blob/main/example/dh_example.dart
[mldsa-example]: https://github.com/bitanon/cipherlib/blob/main/example/mldsa_example.dart
[slhdsa-example]: https://github.com/bitanon/cipherlib/blob/main/example/slhdsa_example.dart
[lms-example]: https://github.com/bitanon/cipherlib/blob/main/example/lms_example.dart
[xmss-example]: https://github.com/bitanon/cipherlib/blob/main/example/xmss_example.dart
[ed25519-example]: https://github.com/bitanon/cipherlib/blob/main/example/ed25519_example.dart
[rsa-signature-example]: https://github.com/bitanon/cipherlib/blob/main/example/rsa_signature_example.dart
[rsa-encryption-example]: https://github.com/bitanon/cipherlib/blob/main/example/rsa_encryption_example.dart
[key-encoding-example]: https://github.com/bitanon/cipherlib/blob/main/example/key_encoding_example.dart
[secp256k1-example]: https://github.com/bitanon/cipherlib/blob/main/example/secp256k1_example.dart
[guide-index]: https://github.com/bitanon/cipherlib/blob/main/guides/README.md
[getting-started]: https://github.com/bitanon/cipherlib/blob/main/guides/getting-started.md
[choosing-a-cipher]: https://github.com/bitanon/cipherlib/blob/main/guides/choosing-a-cipher.md
[authenticated-encryption]: https://github.com/bitanon/cipherlib/blob/main/guides/authenticated-encryption.md
[large-data]: https://github.com/bitanon/cipherlib/blob/main/guides/large-data.md
[block-cipher-modes]: https://github.com/bitanon/cipherlib/blob/main/guides/block-cipher-modes.md
[stream-ciphers]: https://github.com/bitanon/cipherlib/blob/main/guides/stream-ciphers.md
[key-encapsulation]: https://github.com/bitanon/cipherlib/blob/main/guides/key-encapsulation.md
[signatures]: https://github.com/bitanon/cipherlib/blob/main/guides/signatures.md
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
[eax]: https://web.cs.ucdavis.edu/~rogaway/papers/eax.pdf
[rfc7253]: https://www.rfc-editor.org/rfc/rfc7253
[rfc3394]: https://www.rfc-editor.org/rfc/rfc3394
[rfc5649]: https://www.rfc-editor.org/rfc/rfc5649
[rfc4493]: https://www.rfc-editor.org/rfc/rfc4493
[rfc4494]: https://www.rfc-editor.org/rfc/rfc4494
[fips203]: https://doi.org/10.6028/NIST.FIPS.203
[xwing-draft]: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11
[concrete-hybrid-draft]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04
[frodokem-draft]: https://datatracker.ietf.org/doc/html/draft-longa-cfrg-frodokem-04
[rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
[sp800-56a]: https://doi.org/10.6028/NIST.SP.800-56Ar3
[fips186-5]: https://doi.org/10.6028/NIST.FIPS.186-5
[fips204]: https://doi.org/10.6028/NIST.FIPS.204
[fips205]: https://doi.org/10.6028/NIST.FIPS.205
[sec1]: https://www.secg.org/sec1-v2.pdf
[sec2]: https://www.secg.org/sec2-v2.pdf
[rfc5639]: https://www.rfc-editor.org/rfc/rfc5639
[bip340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[rfc6979]: https://www.rfc-editor.org/rfc/rfc6979
[rfc8017]: https://www.rfc-editor.org/rfc/rfc8017
[rfc5480]: https://www.rfc-editor.org/rfc/rfc5480
[rfc8410]: https://www.rfc-editor.org/rfc/rfc8410
[rfc9690]: https://www.rfc-editor.org/rfc/rfc9690
[rfc7919]: https://www.rfc-editor.org/rfc/rfc7919
[rfc9180]: https://www.rfc-editor.org/rfc/rfc9180
[hpke-bis]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-06
[rfc3526]: https://www.rfc-editor.org/rfc/rfc3526
[rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
[rfc8554]: https://www.rfc-editor.org/rfc/rfc8554
[rfc9858]: https://www.rfc-editor.org/rfc/rfc9858
[rfc8391]: https://www.rfc-editor.org/rfc/rfc8391
[ieee1619]: https://standards.ieee.org/ieee/1619/11552/
[sp800-38g]: https://doi.org/10.6028/NIST.SP.800-38G
