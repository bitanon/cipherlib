# Migrating to cipherlib 0.10

cipherlib 0.10.0 changes the shape of its API. An object now holds only a
key, and every call takes its own nonce or IV. The authenticated ciphers
check the tag before they return a byte, and `seal` picks the nonce for
you. Most data encrypted by 0.9 still decrypts: [Data from 0.9](#data-from-09)
lists what does and what does not.

## The new shape

Make one object per key, then pass the IV or nonce to each call:

```dart
// 0.9
final cbc = AES(key).cbc(iv);
final cipherText = cbc.encrypt(message);
final plainText = cbc.decrypt(cipherText);

// 0.10
final cbc = AES(key).cbc();
final cipherText = cbc.encrypt(message, iv: iv);
final plainText = cbc.decrypt(cipherText, iv: iv);
```

For authenticated encryption, `seal` draws a random nonce and returns
nonce, ciphertext and tag in one list, and `open` checks the tag before it
returns the message:

```dart
// 0.9
final aead = ChaCha20(key, nonce).poly1305();
final result = aead.sign(message, aad);
if (!aead.verify(result.data, result.mac.bytes, aad)) {
  throw StateError('Message authenticity check failed');
}
final plainText = aead.convert(result.data);

// 0.10
final aead = ChaCha20Poly1305(key);
final box = aead.seal(message, aad: aad);
// Throws AuthenticationException if box or aad was changed
final plainText = aead.open(box, aad: aad);
```

When a protocol fixes the nonce, pass it yourself:
`aead.encrypt(message, nonce: nonce, aad: aad)` returns ciphertext and tag,
and `aead.decrypt(cipherText, nonce: nonce, aad: aad)` checks and returns the
message.

Call `dispose()` on a keyed object when you are done with it. It zeroes the
key and its schedule, and any later call throws a `StateError`.

## Keys and modes

| 0.9                                                                     | 0.10                                                                       |
| ----------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `const AES(key)`                                                        | `AES(key)`, now a factory, which checks the key and computes its round keys once; `const AES(key)` no longer compiles |
| `AES(key, padding)`, `AES.noPadding(key)`, `AES.byte(key)`, `AES.ansi(key)`, `AES.pkcs7(key)` | `AES(key)`, with the padding on the mode: `aes.cbc(padding: Padding.none)` |
| `aes.key`, `aes.padding`                                                | removed                                                                    |
| `AES(key).ecb()`                                                        | `AES(key).ecb(padding: ...)`                                               |
| `AES(key).cbc(iv)`, `pcbc(iv)`, `ige(iv)`                               | `cbc(padding: ...)`, `pcbc(...)`, `ige(...)`, and `iv:` on each call       |
| `AES(key).ctr(iv, counterBits)`                                         | `ctr(counterBits: n)`, and `iv:` on each call                              |
| `AES(key).cfb(iv, sbyte)`, `cfb8(iv)`, `cfb64(iv)`, `cfb128(iv)`        | `cfb(sbyte: n)`, `cfb8()`, `cfb64()`, `cfb128()`                           |
| `AES(key).ofb(iv, sbyte)`, `ofb8(iv)`, `ofb64(iv)`, `ofb128(iv)`        | `ofb(sbyte: n)`, `ofb8()`, `ofb64()`, `ofb128()`                           |
| `AES(key).gcm(iv, aad: aad, tagSize: t)`                                | `gcm(nonceSize: iv.length, tagSize: t)`, and `nonce:` and `aad:` on each call |
| `AES(key).ccm(iv, aad: aad, tagSize: t)`                                | `ccm(nonceSize: iv.length, tagSize: t)`, and `nonce:` and `aad:` on each call |
| `AES(key).xts(tweak)`                                                   | `AES.xts(key)`, and `tweak:` on each call                                  |
| `AESInXTSMode.fromSector(key, Nonce64.int64(n))`                        | `AES.xts(key)`, and `sector: n` on each call                               |
| `AESInCTRMode.iv(key, nonce: nonce, counter: counter)`                  | `AES(key).ctr()`, and `iv: [...nonce.reverse().bytes, ...counter.reverse().bytes]` |
| `Blowfish(...)` and `Twofish(...)`: the same constructors and modes     | the same changes as AES                                                    |

The classes the modes return have shorter names:

| 0.9                                                  | 0.10                                     |
| ---------------------------------------------------- | ---------------------------------------- |
| `AESInECBMode`, `AESInCBCMode`, `AESInPCBCMode`      | `AESECB`, `AESCBC`, `AESPCBC`            |
| `AESInIGEMode`, `AESInCTRMode`                       | `AESIGE`, `AESCTR`                       |
| `AESInCFBMode`, `AESInOFBMode`, `AESInXTSMode`       | `AESCFB`, `AESOFB`, `AESXTS`             |
| `AESInGCMMode`, `AESInCCMMode`                       | `AESGCM`, `AESCCM`                       |
| `BlowfishInECBMode`, `BlowfishInCBCMode`, `BlowfishInCTRMode` | `BlowfishECB`, `BlowfishCBC`, `BlowfishCTR` |
| `TwofishInECBMode`, `TwofishInCBCMode`, `TwofishInCTRMode`    | `TwofishECB`, `TwofishCBC`, `TwofishCTR`    |

Their constructors are private: make them from `AES`, `Blowfish` or
`Twofish`.

## Calls on a mode

| 0.9                                       | 0.10                                                              |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `mode.encrypt(message)`                   | `mode.encrypt(message, iv: iv)`                                   |
| `mode.decrypt(cipherText)`                | `mode.decrypt(cipherText, iv: iv)`                                |
| `mode.encryptor.convert(message)`         | `mode.encrypt(message, iv: iv)`                                   |
| `mode.encryptor.bind(stream)`             | `stream.transform(mode.encryptor(iv: iv))`                        |
| `mode.decryptor.bind(stream)`             | `stream.transform(mode.decryptor(iv: iv))`                        |
| `mode.encryptString(text)`                | `mode.encryptString(text, iv: iv)`, which encodes UTF-8           |
| `mode.decryptString(text)`                | `mode.decryptString(cipherText, iv: iv)`, which returns a `String` |
| `mode.iv`                                 | removed: you pass the IV, so you have it                          |
| `mode.resetIV()`                          | `randomBytes(n)` for the next call, `n` being the mode's IV size  |
| `mode.name`                               | `mode.name`                                                       |

ECB takes no IV. XTS takes `tweak:` or `sector:`, exactly one of them, in
place of `iv:`.

`encryptString` and `decryptString` take an `encoding:` from
`package:cipherlib/codecs.dart`, `Charset.utf8` by default. To read text that
0.9 encrypted from Latin-1 characters, pass `encoding: Charset.latin1`.

## Authenticated encryption

| 0.9                                                              | 0.10                                                                          |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `AES(key).gcm(iv, aad: aad).encrypt(message)`                    | `AES(key).gcm().encrypt(message, nonce: iv, aad: aad)`                        |
| `AES(key).gcm(iv, aad: aad).decrypt(cipherText)`                 | `AES(key).gcm().decrypt(cipherText, nonce: iv, aad: aad)`                     |
| `gcm.encryptString(text)`, `gcm.decryptString(bytes)`            | `gcm.sealString(text)`, `gcm.openString(box)`, with a random nonce in front   |
| `ccm.encryptor.bind(stream)`, `ccm.decryptor.bind(stream)`       | removed: CCM needs the message length first; `ccm.decrypt` in memory, or `sealer` and `opener` |
| `ChaCha20(key, nonce).poly1305()`                                | `ChaCha20Poly1305(key)`, and `nonce:` on each call                            |
| `XChaCha20(key, nonce).poly1305()`                               | `XChaCha20Poly1305(key)`                                                      |
| `XSalsa20(key, nonce).poly1305()`                                | `XSalsa20Poly1305(key)`, which is NaCl's secretbox and takes no AAD           |
| `ChaCha20(key, nonce8).poly1305()`, with an 8-byte nonce         | `ChaCha20Poly1305.original(key)`                                              |
| `aead.sign(message, aad)`, then `.data` and `.mac`               | `aead.encryptDetached(message, nonce: nonce, aad: aad)`, which returns `(:cipherText, :tag)` |
| `aead.verify(cipherText, mac, aad)`, then `aead.convert(cipherText)` | `aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: mac)`              |
| `chacha20poly1305(message, key, nonce: n, aad: aad)`             | `ChaCha20Poly1305(key).encryptDetached(message, nonce: n, aad: aad)`          |
| `chacha20poly1305(cipherText, key, nonce: n, aad: aad, mac: mac)` | `ChaCha20Poly1305(key).decrypt(cipherText, nonce: n, aad: aad, tag: mac)`    |
| `xchacha20poly1305(...)`, `xsalsa20poly1305(...)`                | the same, on `XChaCha20Poly1305` and `XSalsa20Poly1305`                       |
| `aead.signStream(stream, aad)`, `gcm.encryptor.bind(stream)`     | `stream.transform(aead.encryptor(nonce: nonce, aad: aad))`, which ends with the tag |
| `gcm.decryptor.bind(stream)`                                     | `stream.transform(gcm.unverifiedDecryptor(nonce: iv, aad: aad))`              |
| `aead.verifyStream(stream, mac, aad)`                            | `aead.decrypt` in memory, or `unverifiedDecryptor`                            |
| `AEADResult.verify(tag)`                                         | removed: `decrypt` and `open` check the tag                                   |
| `aead.iv`, `aead.resetIV()`                                      | `seal`, which picks a new nonce every call                                    |

`encrypt` returns the ciphertext followed by the tag, as 0.9's GCM and CCM
did; `XSalsa20Poly1305` puts the tag first, as secretbox does. `seal` puts
the nonce in front of that.

`encryptor` and `unverifiedDecryptor` exist on `AESGCM`, both forms of
`ChaCha20Poly1305` and `XChaCha20Poly1305`: the ciphers that work in one
pass. `unverifiedDecryptor` hands out plaintext before it checks the tag,
and throws `AuthenticationException` at the end of the stream if the tag is
wrong. Use its output only after the stream ends cleanly. For data you
encrypt yourself, prefer `sealer` and `opener`, below.

## Stream ciphers

| 0.9                                                   | 0.10                                                                |
| ----------------------------------------------------- | ------------------------------------------------------------------- |
| `ChaCha20(key, nonce, counter).convert(message)`      | `ChaCha20(key).encrypt(message, nonce: nonce, counter: n)`          |
| `ChaCha20(key, nonce).convert(message)`, with an 8- or 12-byte nonce | `ChaCha20(key).encrypt(message, nonce: nonce, counter: 1)` |
| `chacha20(message, key, nonce: n)`, with an 8- or 12-byte nonce | `ChaCha20(key).encrypt(message, nonce: n, counter: 1)`      |
| `ChaCha20(key, nonce).bind(stream)`, with an 8- or 12-byte nonce | `stream.transform(ChaCha20(key).encryptor(nonce: nonce, counter: 1))` |
| `XChaCha20(...)`, `xchacha20(...)`                    | the same, on `XChaCha20`                                            |
| `Salsa20(key, nonce, counter)`, `salsa20(...)`        | `Salsa20(key).encrypt(message, nonce: nonce, counter: n)`           |
| `XSalsa20(...)`, `xsalsa20(...)`                      | the same, on `XSalsa20`                                             |
| `counter: Nonce64.int64(n)`                           | `counter: n`, an `int`                                              |
| `XOR(key).convert(message)`, `xor(message, key)`      | `XOR(key).encrypt(message)`                                         |
| `XOR(key).convert(message, kPos)`                     | removed                                                             |
| `cipher.iv`, `cipher.resetIV()`                       | removed: pass a new nonce to each call                              |

The counter of `ChaCha20` and `XChaCha20` now starts at 0, as in libsodium
and Go. 0.9 started both at 1 when you gave no counter, so pass
`counter: 1` to decrypt that data. `Salsa20` and `XSalsa20` started at 0 in
0.9 too. A 16-byte ChaCha20 or Salsa20 nonce, or a 32-byte XChaCha20 or
XSalsa20 nonce, still carries its counter, and takes no `counter:`.

Every key size and nonce length that 0.9 accepted for these four ciphers
works the same way in 0.10.

## Large data

Every encryptor and decryptor is a `Converter<List<int>, List<int>>`, so
one object serves `convert`, `Stream.transform` and chunked conversion, and
its stream pipes into an `IOSink`. Its lists are `Uint8List`s. Where 0.9
wrote an output chunk per 16- or 64-byte block, it writes the output of an
input chunk as one chunk. In the padded modes (ECB, CBC, PCBC, IGE) and
XTS, a chunk gives the whole blocks it completes, and the rest comes when
the stream ends.

For new data that does not fit in memory, every authenticated cipher except
`ChaCha20Poly1305.original` has `sealer` and `opener`. They split the data
into 64 KiB chunks and check each chunk before they release it:

```dart
final gcm = AES(key).gcm();
await File('report.pdf').openRead().transform(gcm.sealer()).pipe(
      File('report.pdf.enc').openWrite(),
    );
await File('report.pdf.enc').openRead().transform(gcm.opener()).pipe(
      File('report-copy.pdf').openWrite(),
    );
```

The `stream` extension on single bytes is removed. To encrypt a
`Stream<int>`, batch it into lists first:

```dart
final out = bytes
    .map((b) => [b])
    .transform(mode.encryptor(iv: iv))
    .expand((c) => c);
```

## Removed

| 0.9                                                                                   | 0.10                                                            |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `CipherBase`, `Cipher`, `StreamCipher`, `CipherPair`, `StreamCipherPair`, `SaltedCipher` | extend `Converter<List<int>, List<int>>` for a cipher of your own |
| `AEADCipher`, `AEADStreamCipher`                                                      | the `AEAD` interface, which the authenticated ciphers implement  |
| `AEADResult`, `AEADResultWithIV`, `AEADStreamResult`, `AEADStreamResultWithIV`        | the record from `encryptDetached`                                |
| `AESInCBCModeEncrypt`, `AESInCBCModeDecrypt`, `AESInCTRModeCipher` and the other per-direction classes | the converters from `encryptor()` and `decryptor()` |
| `AESCore`, `BlowfishCore`, `TwofishCore`, `AESInGCMModeCipherCore`, `AESInCCMModeCipherCore` | none                                                       |
| the `poly1305()` extensions on `ChaCha20`, `XChaCha20`, `Salsa20` and `XSalsa20`      | the authenticated cipher classes                                 |
| `chacha20`, `xchacha20`, `salsa20`, `xsalsa20`, `xor` and the `*poly1305` functions   | the classes, as in the tables above                              |
| `Salsa20Poly1305`, `salsa20poly1305`                                                  | `XSalsa20Poly1305` or `XChaCha20Poly1305`: no other library makes this one |
| 16-byte keys, counters and 16-, 28- or 32-byte nonces on the Poly1305 ciphers         | a 32-byte key and the cipher's one nonce size                    |
| `StreamCipherExtension.stream`                                                        | the batching line in [Large data](#large-data)                   |
| `MLKEM.$keygen(d, z)`, `MLKEM.$encaps(ek, m)`                                         | `keygen(seed: [...d, ...z])`; `encaps(ek)`, which draws `m` itself |
| public `key`, `iv`, `aad`, `cipher`, `algo` and `counterBytes` fields, `$otk`, `$aead`, `XChaCha20.subkey`, `XChaCha20.subnonce`, `Salsa20.convert(otk:)` | none; the authenticated ciphers have `nonceSize` and `tagSize` |

## Changed behavior

| 0.9                                                                 | 0.10                                                                         |
| ------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| a wrong key, IV or tag size in AES, Blowfish or Twofish throws `StateError` | throws `ArgumentError` naming the parameter, as the stream ciphers already did |
| a CTR `counterBits` or an AES CFB or OFB `sbyte` out of range throws `StateError` | throws `RangeError` naming it                                      |
| a failed tag throws `StateError('Message authentication check failed')` or `StateError('Message authenticity check failed')` | throws `AuthenticationException` |
| authenticated input shorter than the tag throws `StateError('Invalid message size')` | throws `AuthenticationException`                                  |
| a GCM tag of 1 to 16 bytes                                          | 12 to 16 bytes                                                               |
| a GCM nonce of any length, empty included                           | 1 byte or more                                                               |
| CCM draws a 13-byte nonce when you give none                        | `ccm()` uses a 12-byte nonce; a 13-byte nonce limits a message to 65,535 bytes |
| an XTS key of 32, 48 or 64 bytes                                    | 32 or 64 bytes, with two different halves                                    |
| a Blowfish key of 1 to 56 bytes                                     | 4 to 56 bytes                                                                |
| a one-shot `decrypt` reads a pad longer than one block              | throws `StateError('Invalid padding')`, as the stream decryptor did; `Padding.zero` strips at most one block of zeros |
| a custom `Padding` overrides `unpad(block, [size])`                 | overrides `unpad(block, [size, blockSize])`                                  |
| `Padding.pad`, `getPadLength` and `unpad` throw `StateError('Invalid block size')` for a `size` outside the block | throw `RangeError` (an `ArgumentError`) naming `size` |
| `Nonce64(data)`, `Nonce128(data)` and their `bytes` constructors pad or cut a list of the wrong length | throw `ArgumentError`; `Nonce(data, size)` still pads |
| a message longer than the cipher allows is not checked, except by CCM | throws `ArgumentError` before any output                                   |
| `MLKEM.decaps` accepts a decapsulation key whose stored hash of the encapsulation key does not match | throws `ArgumentError` naming `decapsulationKey` |
| `encryptString` encrypts UTF-16 code units, cutting each to 8 bits | encodes UTF-8 by default                                                      |
| `decryptString` takes a `String` and returns bytes                  | takes bytes and returns a `String`                                           |
| `AES`, `Blowfish` and `Twofish` read your key list when you make a mode | read it once, into the key schedule, when you make the `AES`, `Blowfish` or `Twofish` object |

The limits are 2^36 - 32 bytes for GCM, 2^36 bytes for GCM-SIV, and
2^38 - 64 bytes for the IETF ChaCha20-Poly1305 and XChaCha20-Poly1305. A
CCM message may be 2^(8 * (15 - nonceSize)) - 1 bytes long. CTR stops after
2^counterBits blocks, an XTS data unit after 2^20 blocks (16 MiB), and the
raw ChaCha20, XChaCha20, Salsa20 and XSalsa20 stop before their counter
wraps.

Bad input to the unauthenticated modes keeps its 0.9 errors:
`StateError('Invalid input size')` and `StateError('Invalid padding')`. A
disposed object, and an `encryptor` used a second time, throw `StateError`.
`seal`, `open`, `sealString`, `openString`, `sealer` and `opener` on
`ChaCha20Poly1305.original` throw `UnsupportedError`: an 8-byte nonce is too
short to pick at random. So do `seal`, `open`, `sealString` and
`openString` on AES-GCM and AES-CCM made with a nonce under 12 bytes.

## New in 0.10

- `seal`, `open`, `sealString` and `openString` on every authenticated
  cipher, with a random nonce inside.
- `sealer` and `opener`, for data larger than memory, checked chunk by
  chunk.
- `AES(key).gcmSiv()`, AES-GCM-SIV (RFC 8452), for nonces that may repeat.
  It takes a 16- or 32-byte key.
- `dispose()` on every keyed object.
- `AuthenticationException`, thrown by every failed tag check.

## Data from 0.9

With the same key, nonce or IV and options, 0.10 decrypts what 0.9
encrypted with:

- every AES, Blowfish and Twofish mode, except XTS with a 48-byte key, a
  key with two equal halves or a data unit over 16 MiB, Blowfish with a
  key under 4 bytes, and CTR with a message over 2^counterBits blocks,
  whose counter wrapped;
- AES-GCM with a tag of 12 to 16 bytes and a nonce of 1 byte or more, and
  AES-CCM;
- ChaCha20-Poly1305 with a 32-byte key and a 12-byte nonce, and
  XChaCha20-Poly1305 with a 32-byte key and a 24-byte nonce, when you gave
  no counter;
- ChaCha20, XChaCha20, Salsa20, XSalsa20 and XOR, with `counter: 1` for
  ChaCha20 and XChaCha20 data made without a counter, except a message
  whose counter wrapped.

0.10 cannot read what 0.9 encrypted with:

- AES-GCM with a tag under 12 bytes or an empty nonce;
- a Poly1305 cipher with a 16-byte key, a counter, or a 16-, 28- or 32-byte
  nonce;
- `ChaCha20` with an 8-byte nonce and `poly1305()`, and
  `XSalsa20Poly1305`: 0.9 computed their tags differently from libsodium,
  which 0.10 follows;
- `Salsa20Poly1305`.

To keep such data, decrypt it in a program that depends on cipherlib 0.9.x
and encrypt it again with 0.10.

[All guides](README.md) · Next: [Nonces and limits](nonces-and-limits.md)
