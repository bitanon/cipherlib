# Choosing a cipher

cipherlib has authenticated ciphers, raw stream ciphers, block cipher
modes, AES key wrap, AES-CMAC, XOR, a key encapsulation and a key
agreement. Most programs need only an authenticated cipher. Start from
what you want to do:

| You want to                                          | Use                                   | Guide                                                   |
| ---------------------------------------------------- | ------------------------------------- | ------------------------------------------------------- |
| Encrypt messages or records of your own              | `XChaCha20Poly1305`                   | [Authenticated encryption](authenticated-encryption.md) |
| Encrypt where a standard or the other side needs AES | `AES(key).gcm()`                      | [Authenticated encryption](authenticated-encryption.md) |
| Encrypt under nonces that might repeat               | `AES(key).gcmSiv()`                   | [Authenticated encryption](authenticated-encryption.md) |
| Encrypt with no nonce, so equal values look alike    | `AES.siv(key, nonceSize: 0)`          | [Authenticated encryption](authenticated-encryption.md) |
| Encrypt a file or a stream larger than memory        | `sealer` and `opener` of one of these | [Large data and files](large-data.md)                   |
| Follow RFC 8439, as TLS and WireGuard do             | `ChaCha20Poly1305`                    | [Authenticated encryption](authenticated-encryption.md) |
| Follow a protocol that names AES-CCM                 | `AES(key).ccm()`                      | [Authenticated encryption](authenticated-encryption.md) |
| Follow a protocol that names AES-EAX                 | `AES(key).eax()`                      | [Authenticated encryption](authenticated-encryption.md) |
| Follow OpenPGP, or a protocol that names AES-OCB     | `AES(key).ocb()`                      | [Authenticated encryption](authenticated-encryption.md) |
| Read or write NaCl's secretbox                       | `XSalsa20Poly1305`                    | [Authenticated encryption](authenticated-encryption.md) |
| Read or write libsodium's original ChaCha20-Poly1305 | `ChaCha20Poly1305.original`           | [Authenticated encryption](authenticated-encryption.md) |
| Match a raw ChaCha20, XChaCha20, Salsa20 or XSalsa20 | `ChaCha20` and the others             | [Stream ciphers](stream-ciphers.md)                     |
| Match AES-CBC, CTR or another block mode             | `AES(key).cbc()` and the others       | [Block cipher modes](block-cipher-modes.md)             |
| Encrypt the sectors of a disk                        | `AES.xts(key)`                        | [Block cipher modes](block-cipher-modes.md)             |
| Wrap a data key under a master key                   | `AES(key).kw()`                       | [Block cipher modes](block-cipher-modes.md)             |
| Encrypt a number into a number of the same length    | `AES(key).ff1()`                      | [Block cipher modes](block-cipher-modes.md)             |
| Tag a message where a protocol names AES-CMAC        | `AES(key).cmac()`                     | [Block cipher modes](block-cipher-modes.md)             |
| Agree on a key with another party                    | `MLKEM.kem768()`                      | [Key encapsulation](key-encapsulation.md)               |
| Agree on a key that holds if ML-KEM or X25519 breaks | `XWing()`                             | [Key encapsulation](key-encapsulation.md)               |
| Agree on a key where a protocol names X25519         | `X25519()`                            | [Key encapsulation](key-encapsulation.md)               |
| Agree on a key where a standard names a NIST curve   | `ECDH.p256()`, `.p384()` or `.p521()` | [Key encapsulation](key-encapsulation.md)               |
| Agree on a key in a finite-field group of TLS or SSH | `DH.ffdhe3072()`, `DH.modp2048()`     | [Key encapsulation](key-encapsulation.md)               |
| Send a key under an RSA key, as JWE and CMS do       | `RSAOAEP(sha256)`, `RSAKEM(sha256)`   | [Key encapsulation](key-encapsulation.md)               |
| Sign a message that anyone can check                 | `ECDSA.p256()`, `.p384()`, `.p521()`  | [Signatures](signatures.md)                             |

The table splits on one question first: **does it matter if someone changes
the data?** It nearly always does. An authenticated cipher (AEAD) encrypts
the data and makes a tag, and refuses a changed message before it returns
any byte of it. The raw stream ciphers and the block modes have no tag, so a
change to their ciphertext goes unnoticed.

## The default: XChaCha20-Poly1305

Pick `XChaCha20Poly1305` when you encrypt data of your own and nothing
outside your program decides the cipher:

- **Random nonces are safe.** Its 24-byte nonce is long enough to pick at
  random for any practical number of messages under one key, so `seal` can
  pick it every time. The random 12-byte nonces of ChaCha20-Poly1305 and AES-GCM
  may repeat after about 2^32 messages under one key, and a repeated nonce
  exposes both messages.
- **It is fast.** On the VM it is more than twice as fast as AES-256-GCM
  for messages of 1 KB and more, as [BENCHMARK.md](../BENCHMARK.md) shows.
- **Other libraries read it.** Its output is the same as libsodium's
  `crypto_aead_xchacha20poly1305_ietf` and Go's `chacha20poly1305.NewX`.

## AES-GCM, AES-GCM-SIV and AES-SIV

- **`AES(key).gcm()`** is the choice where a standard or the other side
  requires AES. Its output is the same as Go's
  `crypto/cipher` GCM and OpenSSL's. Its random 12-byte nonces have the
  limit above, and a repeated nonce in GCM also lets anyone forge tags
  under the key.
- **`AES(key).gcmSiv()`** (RFC 8452) is for a key whose nonces might
  repeat. A repeated nonce reveals only whether the two messages under it,
  with their additional data, are the same. Its random nonces stay safe for
  2^32 messages of up to 8 GiB under one key, or 2^48 of up to 32 MiB. It
  takes a 16- or 32-byte key, and reads each message twice.
- **`AES.siv(key)`** (RFC 5297) resists a repeated nonce the same way,
  with a 16-byte nonce by default, and with `nonceSize: 0` needs none:
  equal values with equal additional data then encrypt the same, so a
  stored value can be found by its ciphertext. That equality is all it
  shows, but it shows it to anyone who sees the ciphertexts, so use it
  only where that is the point. It takes a 32-, 48- or 64-byte key, two
  AES keys, and also reads each message twice.

The AES of cipherlib is pure Dart and uses table lookups, which are not
guaranteed to run in constant time. Weigh where your program runs before
you use it where cache-timing side channels matter.

## For compatibility

These fit data or protocols that already name them:

- **`ChaCha20Poly1305`** is RFC 8439, used by TLS and WireGuard, and the
  same as libsodium's `crypto_aead_chacha20poly1305_ietf` and Go's
  `chacha20poly1305`. Its nonce is 12 bytes.
- **`AES(key).ccm()`** is RFC 3610, for protocols that require CCM.
  AES-GCM is 1.6 to 1.7 times as fast for 1 MB messages on the VM, in
  [BENCHMARK.md](../BENCHMARK.md).
- **`AES(key).eax()`** is the EAX mode of Bellare, Rogaway and Wagner, for
  protocols that require it, such as OpenPGP (RFC 9580). Its nonce may be
  any length, 16 bytes by default, and it runs AES twice for each block.
- **`AES(key).ocb()`** is OCB3 (RFC 7253), the AEAD that OpenPGP requires.
  Its nonce is 1 to 15 bytes, 15 by default, and it runs AES once for each
  block, encrypting and authenticating in one pass.
- **`XSalsa20Poly1305`** is NaCl's `crypto_secretbox`, byte for byte, with
  the tag in front of the ciphertext. It takes no additional data.
- **`ChaCha20Poly1305.original`** is libsodium's
  `crypto_aead_chacha20poly1305`. Its 8-byte nonce is too short to pick at
  random, so its `seal`, `open`, `sealer` and `opener` throw an
  `UnsupportedError`: pass a nonce that never repeats under the key, such
  as a message counter, to `encrypt` and `decrypt`.

Every one of them implements `AEAD`, so code written against the interface
takes any of them, and you can change your choice in one place:

```dart
Uint8List protect(AEAD aead, String text) => aead.sealString(text);

protect(XChaCha20Poly1305(key), 'hello'); // 24 + 5 + 16 = 45 bytes
protect(AES(key).gcm(), 'hello'); // 12 + 5 + 16 = 33 bytes
```

## Ciphers without a tag

`ChaCha20`, `XChaCha20`, `Salsa20` and `XSalsa20`, and the block modes of
`AES`, `Blowfish` and `Twofish`, hide data but do not notice a change. Use
them to read or write data for software that uses them. Among the block
modes, ECB is not recommended, as it is open to pattern analysis. XTS is
made for data on block storage devices, such as a disk. Blowfish has a
64-bit block, which makes it unsuitable for large volumes of data under one
key: for new data, use AES.

## Wrapping a key

`AES(key).kw()` and `AES(key).kwp()` encrypt a key, such as the data key of
a file, under a key-encryption key, and `unwrap` refuses a wrapped key that
was changed. They take no nonce, so the same key always wraps to the same
bytes: wrap only keys and other random secrets. Use them where a format
names AES key wrap, such as JWE's `A256KW` or OpenPGP's ECDH keys; for a
format of your own, an AEAD protects a key as well.
[Block cipher modes](block-cipher-modes.md) covers both classes.

## Numbers that keep their form

`AES(key).ff1()` encrypts a number, such as the middle digits of a card
number, into a number of the same length, for a database column or a
message field that cannot grow. Its output has no tag and no nonce, so a
change goes unnoticed and equal values under one tweak encrypt the same.
Use it only where the form of the data is fixed; anywhere else, an AEAD
protects more.

## A tag without encryption

`AES(key).cmac()` makes a tag for a message that stays readable, such as a
command or a sensor reading, and `verify` refuses a changed one. Use it
where a protocol names AES-CMAC, such as LoRaWAN or the protected
management frames of Wi-Fi; for a format of your own, HMAC from
`hashlib` does the same. [Block cipher modes](block-cipher-modes.md)
covers it.

## XOR

`XOR(key)` XORs each byte of the message with the key, repeated as often as
the message needs. It is not intended for security, only for basic
obfuscation. A message that matches the key comes out as zeros:

```dart
XOR([1, 2, 3]).encrypt([1, 2, 3, 4]); // [0, 0, 0, 5]
```

## Agreeing on a key: ML-KEM

The ciphers above need a key that both sides already share. ML-KEM (FIPS 203) lets two parties agree on a 32-byte shared secret, safe against an
attacker with a quantum computer. `MLKEM.kem512()`, `MLKEM.kem768()` and
`MLKEM.kem1024()` are its security categories 1, 3 and 5. Derive the
cipher's key from the secret with a key derivation, such as `hkdf` from
`hashlib.dart`:

```dart
final kem = MLKEM.kem768();
final alice = kem.keygen(); // Alice publishes alice.encapsulationKey
final bob = kem.encaps(alice.encapsulationKey); // Bob sends bob.cipherText
final shared = kem.decaps(alice.decapsulationKey, bob.cipherText);
final key = hkdf(shared.bytes, info: toUtf8('chat v1'), keyLength: 32);
final aead = XChaCha20Poly1305(key.bytes);
```

A changed ciphertext does not throw: Alice gets a different secret, and
the two sides fail to agree. `XWing()` is used the same way and pairs
ML-KEM-768 with X25519, so its secret holds while either one does; its
decapsulation key is a 32-byte seed. `MLKEM1024P384()` pairs ML-KEM-1024
with P-384 the same way, at a higher security level. `FrodoKEM.aes976()`
and its like are the cautious choice, on lattices with no structure, with
keys of tens of kilobytes.
[Key encapsulation](key-encapsulation.md)
covers the rest, and X25519 (RFC 7748), the key agreement that protocols
such as TLS 1.3 and Signal use: it is faster and its keys are 32 bytes,
but it is not safe against a quantum computer. `ECDH.p256()`,
`ECDH.p384()` and `ECDH.p521()` are the same kind of key agreement on the
NIST curves, for where a standard names one of them, and `DH` is the older
one in the finite-field groups of RFC 7919 and RFC 3526, for a protocol
that still names one: its keys are 256 bytes and more, and it is many times
slower.

None of these shows who sent a message. A signature does: `ECDSA.p256()`,
or the same on P-384 or P-521, signs with a private key, and anyone with
the public key checks that a message comes from its holder, unchanged.
`RSAPSS(sha256)` does the same with an RSA key, for a protocol or a
certificate that asks for one: its signatures are 256 bytes and more, and
signing is tens of times slower.
[Signatures](signatures.md) covers it.

## Next

- [Authenticated encryption](authenticated-encryption.md): every AEAD, its
  sizes and its errors.
- [Nonces and limits](nonces-and-limits.md): when a nonce may be random,
  and how much one key may encrypt.
- [Performance and platforms](performance-and-platforms.md): how fast each
  cipher runs on the VM and on the web.

[All guides](README.md) · Next: [Authenticated encryption](authenticated-encryption.md)
