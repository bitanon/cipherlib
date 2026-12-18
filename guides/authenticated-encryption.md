# Authenticated encryption

An authenticated cipher (AEAD) encrypts a message and makes a tag, and
checks the tag before it returns any byte of a message, so a message that
someone changed is refused instead of returned. Every AEAD in cipherlib
implements the `AEAD` interface, and a failed check throws
`AuthenticationException`. This guide covers both, and each cipher.

## The ciphers

| Class               | Make it with                     | Key bytes    | Nonce bytes    | Tag bytes          |
| ------------------- | -------------------------------- | ------------ | -------------- | ------------------ |
| `XChaCha20Poly1305` | `XChaCha20Poly1305(key)`         | 32           | 24             | 16                 |
| `ChaCha20Poly1305`  | `ChaCha20Poly1305(key)`          | 32           | 12             | 16                 |
| `ChaCha20Poly1305`  | `ChaCha20Poly1305.original(key)` | 32           | 8              | 16                 |
| `XSalsa20Poly1305`  | `XSalsa20Poly1305(key)`          | 32           | 24             | 16                 |
| `AESGCM`            | `AES(key).gcm()`                 | 16, 24 or 32 | 12 (1 or more) | 16 (12 to 16)      |
| `AESCCM`            | `AES(key).ccm()`                 | 16, 24 or 32 | 12 (7 to 13)   | 16 (4 to 16, even) |
| `AESGCMSIV`         | `AES(key).gcmSiv()`              | 16 or 32     | 12             | 16                 |
| `AESSIV`            | `AES.siv(key)`                   | 32, 48 or 64 | 16 (0 or more) | 16                 |
| `AESEAX`            | `AES(key).eax()`                 | 16, 24 or 32 | 16 (1 or more) | 16 (4 to 16)       |
| `AESOCB`            | `AES(key).ocb()`                 | 16, 24 or 32 | 15 (1 to 15)   | 16 (8 to 16)       |

`gcm()`, `ccm()`, `eax()` and `ocb()` take any size in brackets as
`nonceSize:` and `tagSize:`, such as
`AES(key).ccm(nonceSize: 13, tagSize: 8)`, and `AES.siv()` as
`nonceSize:`; each uses the number before the brackets when you pass none. Each object reports its sizes as `nonceSize` and `tagSize`,
and its algorithm as `name`, such as `XChaCha20/Poly1305` or
`AES/GCM/NoPadding`.

- `XChaCha20Poly1305` is libsodium's `crypto_aead_xchacha20poly1305_ietf`
  and Go's `chacha20poly1305.NewX`. Its nonce is long enough to pick at
  random for any practical number of messages under one key.
- `ChaCha20Poly1305` is RFC 8439, as in TLS and WireGuard, libsodium's
  `crypto_aead_chacha20poly1305_ietf` and Go's `chacha20poly1305`.
- `ChaCha20Poly1305.original` is libsodium's `crypto_aead_chacha20poly1305`.
  Its 8-byte nonce is too short to pick at random: pass one that never
  repeats under the key, such as a message counter, to `encrypt` and
  `decrypt`.
- `XSalsa20Poly1305` is NaCl's `crypto_secretbox`, byte for byte. Its tag
  covers the ciphertext alone and comes in front of it, and it takes no
  additional data.
- `AESGCM` follows NIST SP 800-38D, and gives the output of Go's
  `crypto/cipher` and OpenSSL. `AESCCM` follows RFC 3610. `AESGCMSIV`
  follows RFC 8452: a repeated nonce reveals only whether the two messages
  under it, with their additional data, are the same.
- `AESSIV` follows RFC 5297, as the AEAD of its section 6, and resists a
  repeated nonce the same way. Its key is two AES keys of the same size,
  the CMAC key first, and its 16-byte tag, the synthetic IV, comes in front
  of the ciphertext. Its tag covers the additional data, then the nonce,
  then the message. With `nonceSize: 0` it takes an empty nonce and is
  deterministic: equal messages with equal additional data encrypt the
  same. RFC 5297 allows a list of additional data; `AESSIV` takes one, so
  a library that takes the list gives the same bytes for the list
  `[aad, nonce]`, or `[aad]` without a nonce.
- `AESEAX` follows the EAX paper of Bellare, Rogaway and Wagner, and gives
  the output of PyCryptodome's `MODE_EAX` and PointyCastle's `EAX`. It
  encrypts in counter mode, and its tag, after the ciphertext, is the CMAC
  of the nonce, the additional data and the ciphertext. Keep its key for
  EAX alone: CMAC under the same key makes a tag for any message.
- `AESOCB` follows RFC 7253 (OCB3), the AEAD that OpenPGP (RFC 9580)
  requires, and gives the output of PyCryptodome's `MODE_OCB` and, at its
  sizes, the `cryptography` package's `AESOCB3`. It encrypts each block
  once, between two XORs with an offset, and its tag, after the
  ciphertext, covers the message and the additional data. Keep one tag
  size for a key, as RFC 7253 asks, and keep the key for OCB alone: ECB,
  CTR or GCM under the same key can give away the offsets that let anyone
  swap blocks of a message unnoticed.

[Choosing a cipher](choosing-a-cipher.md) says which to use.

## Seal and open

`seal` picks a new random nonce, and `open` reads it back:

```dart
final aead = XChaCha20Poly1305(key);
final box = aead.seal(message);
final opened = aead.open(box); // the message
```

The box is the nonce, the ciphertext and the tag, or the nonce, the tag and
the ciphertext for `XSalsa20Poly1305`: 24 + 15 + 16 = 55 bytes for a
15-byte message here. `open` throws `AuthenticationException` if the tag
does not match, or the box is too short to hold a nonce and a tag.

`sealString` encodes text, as UTF-8 unless you pass another `Charset`, then
seals it. `openString` opens and decodes:

```dart
final box = aead.sealString('café', encoding: Charset.latin1);
aead.openString(box, encoding: Charset.latin1); // 'café'
```

## Additional data

The additional data `aad` is authenticated but not encrypted, such as a
header sent in the clear. Every call takes it, except on
`XSalsa20Poly1305`, and opening needs the same bytes:

```dart
final header = toUtf8('id=42');
final box = aead.seal(message, aad: header);
aead.open(box, aad: header); // the message
aead.open(box, aad: toUtf8('id=43')); // throws AuthenticationException
aead.open(box); // throws AuthenticationException
```

## Your own nonce

When a protocol fixes the nonce, or sends it apart, pass it to `encrypt`
and `decrypt`: `nonceSize` bytes, never used for two messages under one
key. `encrypt` returns what `seal` returns after the nonce. This is the
example of RFC 8439, section 2.8.2:

```dart
final aead = ChaCha20Poly1305(fromHex(
    '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'));
final nonce = fromHex('070000004041424344454647');
final aad = fromHex('50515253c0c1c2c3c4c5c6c7');
final message = toUtf8("Ladies and Gentlemen of the class of '99: If I "
    'could offer you only one tip for the future, sunscreen would be it.');
final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
toHex(sealed.sublist(0, 16)); // 'd31a8d34648e60db7b86afbc53ef7ec2'
toHex(sealed.sublist(sealed.length - 16)); // '1ae10b594f09e26a7e902ecbd0600691'
aead.decrypt(sealed, nonce: nonce, aad: aad); // the message
```

A nonce of another length throws an `ArgumentError`: a 12-byte nonce given
to `XChaCha20Poly1305` throws
`Invalid argument (nonce): length must be 24 bytes: 12`. `decrypt` with a
wrong nonce of the right length throws `AuthenticationException`.

`encryptDetached` returns the ciphertext and the tag apart, as the record
`(:cipherText, :tag)`, and `decrypt` takes such a tag as `tag:`:

```dart
final (:cipherText, :tag) = aead.encryptDetached(message, nonce: nonce);
aead.decrypt(cipherText, nonce: nonce, tag: tag); // the message
```

## Nonce and tag sizes, and limits

A GCM nonce of 12 bytes is the one to use: any other length is hashed into
the first counter block, as SP 800-38D says. `gcm()` takes a nonce of 1
byte or more, as Go's `crypto/cipher` does, but a nonce of n bytes has only
2^(8n) values: one shorter than 12 bytes is too short to pick at random,
so use it only as a counter that never repeats under the key. `eax()` too
takes a nonce of 1 byte or more, which CMAC reads whole; its default is 16
bytes. `ocb()` takes a nonce of 1 to 15 bytes; its default is 15, as in
OpenPGP. A CCM nonce leaves `15 - nonceSize` bytes for the length of the
message, so a longer nonce allows a shorter message.

A guess passes a tag of t bytes once in 2^(8t) tries. A GCM tag may be 12
to 16 bytes, as Go's `crypto/cipher` allows. A CCM or EAX tag may be as
short as 4 bytes, which a guess passes once in about 4 billion tries: few
enough for someone who can send many forged messages. An OCB tag may be 8
to 16 bytes, once in about 2^64 tries at its shortest. Keep the 16-byte
default unless a protocol fixes a shorter tag.

`seal`, `open`, `sealString` and `openString` need a nonce of 12 bytes or
more, which is safe to pick at random. With a shorter one, as in
`ChaCha20Poly1305.original` or a GCM, CCM, EAX or OCB made with
`nonceSize: 8`, they throw:

```text
Unsupported operation: A nonce of 8 bytes is too short to pick at random: pass a nonce to encrypt and decrypt
```

Some ciphers limit the length of a message or of its additional data:

| Cipher                                  | Longest message                    | Longest `aad`  |
| --------------------------------------- | ---------------------------------- | -------------- |
| `ChaCha20Poly1305`, `XChaCha20Poly1305` | 2^38 - 64 bytes                    |                |
| `AESGCM`                                | 2^36 - 32 bytes                    |                |
| `AESGCMSIV`                             | 2^36 bytes                         | 2^36 bytes     |
| `AESSIV`                                | 2^35 bytes                         |                |
| `AESCCM`                                | 2^(8 * (15 - nonceSize)) - 1 bytes | 2^32 - 1 bytes |

That is 16 MiB - 1 bytes for CCM with its default 12-byte nonce.
`ChaCha20Poly1305.original`, `XSalsa20Poly1305`, `AESEAX` and `AESOCB`
have no limit that a message can reach. A longer message throws an
`ArgumentError` before any output: a CCM with a 13-byte nonce, given
65,536 bytes, throws
`Invalid argument (message): longer than 65535 bytes: 65536`.

## Large data

For a file or a stream too large for memory, `sealer` and `opener` work in
chunks of 64 KiB, each checked on its own. `ChaCha20Poly1305.original`
throws an `UnsupportedError` from both, as its nonce does not fit their
format. `AESSIV` takes them at any `nonceSize`, even 0, as the format
picks its own key and nonces. `AESGCM`, `AESEAX`, `ChaCha20Poly1305`
(both forms) and `XChaCha20Poly1305` also have `encryptor` and
`unverifiedDecryptor`, which are not part of `AEAD`, for data with one tag
that another program reads or wrote.
[Large data and files](large-data.md) covers both.

## Errors

| Error                     | Thrown for                                                                               |
| ------------------------- | ---------------------------------------------------------------------------------------- |
| `AuthenticationException` | a tag that does not match, or input too short to hold one                                |
| `ArgumentError`           | a size, a length or additional data that the cipher refuses                              |
| `RangeError`              | a `gcm()`, `eax()` or `ocb()` size, or a `ccm()` or `AES.siv()` nonce size, out of range |
| `UnsupportedError`        | a call that the cipher, its nonce or its key size cannot make                            |
| `StateError`              | any call after `dispose()`, or an `encryptor` used twice                                 |

A tag does not match when the ciphertext, the tag, the nonce or the
additional data changed, or the key is not the one that sealed it, with one
exception: none of these AEADs commits to its key. Whoever knows two keys
can make one box that opens under both, to two different messages. That
matters only where the one who seals may be the attacker, and the box may
be opened with more than one key: a message whose sender picks the key and
someone else checks it later, or a server that tries a box against a list
of keys, such as keys derived from guessed passwords. There, send a value
derived from the key with the box, such as an `hkdf` output under its own
`info`, and compare it with `isEqual` before you open.
`AuthenticationException` does not say which: that is no help to a reader,
and could help someone forging messages. No byte of the message comes
with it, and it prints as
`AuthenticationException: Message authentication check failed`.

The other errors name what is wrong, such as `XSalsa20Poly1305` given
additional data, and `gcmSiv()` on a 24-byte key:

```text
Invalid argument(s) (aad): XSalsa20Poly1305 takes no additional data
Unsupported operation: AES-GCM-SIV takes a key of 16 or 32 bytes, not 24
```

## Dispose

`dispose()` on `XChaCha20Poly1305`, `ChaCha20Poly1305` and
`XSalsa20Poly1305` zeroes the cipher's copy of the key. `AESGCM`, `AESCCM`,
`AESGCMSIV`, `AESEAX` and `AESOCB` use the round keys of the `AES` object
that made them, so `AES.dispose()` zeroes those, the GHASH table, the CMAC
subkeys and the EAX blocks, and stops every mode made from it. `AESSIV`
holds the round keys of its own two halves: its `dispose()` zeroes them,
the CMAC subkeys and the first step of its tag. Any later call throws:

```text
StateError: Bad state: The cipher is disposed
```

## Next

- [Large data and files](large-data.md): `sealer` and `opener`, and the
  single-tag streams.
- [Nonces and limits](nonces-and-limits.md): how to pick nonces, and how
  much one key may encrypt.
- [Secrets in memory](secrets-and-memory.md): what `dispose()` zeroes.

[All guides](README.md) · Next: [Large data and files](large-data.md)
