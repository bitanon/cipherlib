# Stream ciphers

A stream cipher turns a key, a nonce and a block counter into a keystream,
and XORs it with the message. `encrypt` and `decrypt` do the same, and the
output is as long as the input. This guide covers ChaCha20, XChaCha20,
Salsa20 and XSalsa20: their nonces and counters, streams and limits, then
`XOR` and the nonce helpers.

A raw stream cipher has no tag, so a change to the ciphertext goes
unnoticed. For new data, use `ChaCha20Poly1305`, `XChaCha20Poly1305` or
`XSalsa20Poly1305`, as
[Authenticated encryption](authenticated-encryption.md) shows. Use the
ciphers here for a format or protocol that names one.

## Encrypt and decrypt

Each cipher holds a key of 16 or 32 bytes. Every call takes a nonce, and
the 64-byte block to start from as `counter`, 0 by default:

```dart
final chacha = ChaCha20(key);
final cipherText = chacha.encrypt(message, nonce: nonce);
final plainText = chacha.decrypt(cipherText, nonce: nonce);
chacha.dispose();
```

RFC 8439 encrypts from block 1, because its AEAD keeps block 0 for the
Poly1305 key. This is its example from section 2.4.2:

```dart
final chacha = ChaCha20(fromHex(
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'));
final nonce = fromHex('000000000000004a00000000');
final sunscreen = toUtf8("Ladies and Gentlemen of the class of '99: "
    'If I could offer you only one tip for the future, '
    'sunscreen would be it.');
chacha.encrypt(sunscreen, nonce: nonce, counter: 1);
// 6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b...
```

`dispose()` zeroes the cipher's copy of the key, and every later call
throws `StateError: Bad state: The cipher is disposed`.

## Nonces and counters

| Cipher      | Nonce    | Counter                                                  |
| ----------- | -------- | -------------------------------------------------------- |
| `ChaCha20`  | 12 bytes | 32 bits: the IETF form of RFC 8439                       |
| `ChaCha20`  | 8 bytes  | 64 bits: the original form                               |
| `ChaCha20`  | 16 bytes | in the nonce: 8 bytes of counter, then 8 of nonce        |
| `XChaCha20` | 24 bytes | 64 bits, as libsodium and Go take it                     |
| `XChaCha20` | 28 bytes | 32 bits                                                  |
| `XChaCha20` | 32 bytes | in the nonce: 16 bytes, 8 of counter, then 8 more        |
| `Salsa20`   | 8 bytes  | 64 bits                                                  |
| `Salsa20`   | 16 bytes | in the nonce: 8 bytes of nonce, then 8 of counter        |
| `XSalsa20`  | 24 bytes | 64 bits                                                  |
| `XSalsa20`  | 32 bytes | in the nonce: 24 bytes of nonce, then 8 of counter       |

A counter inside the nonce is 64 bits, least significant byte first. With
such a nonce, `counter:` throws an `ArgumentError`, such as
`Invalid argument(s) (counter): not expected with a 16-byte nonce`. A nonce
of another length throws one that lists the lengths, such as
`Invalid argument (nonce): length must be one of [8, 12, 16] bytes: 10`.

Nonces of 8 or 12 bytes are too short to pick at random for many messages.
XChaCha20 and XSalsa20 take a 24-byte nonce, long enough to pick at random
for every message: they derive a key for each nonce, with HChaCha20 or
HSalsa20, then run ChaCha20 or Salsa20 under it.

```dart
final xchacha = XChaCha20(key);
final nonce = randomBytes(24);
final cipherText = xchacha.encrypt(message, nonce: nonce);
```

### Data from 0.9

ChaCha20 and XChaCha20 start at block 0, as libsodium and Go do. 0.9
started both at block 1 when you gave no counter, so pass `counter: 1` to
decrypt that data. Salsa20 and XSalsa20 started at 0 in 0.9 too.
[Migrating to 0.10](migrating-to-0.10.md) lists the rest.

## Limits

A cipher refuses a message that needs more blocks than its counter has
left, where the keystream would repeat. With a 32-bit counter, a message
holds at most 2^32 blocks of 64 bytes, 256 GiB, from block 0:

```dart
chacha.encrypt(List.filled(65, 0), nonce: nonce12, counter: 0xFFFFFFFF);
// ArgumentError: Invalid argument (message): needs more blocks than the
// 32-bit counter has left: 65
```

A negative `counter`, or one past 32 bits with a 12-byte ChaCha20 or
28-byte XChaCha20 nonce, throws a `RangeError`. On the web, a `counter` is
exact up to 2^53.

## Streams

`encryptor` and `decryptor` return a `Converter<List<int>, List<int>>`. The
keystream carries on from one chunk to the next, and each input chunk
gives one output chunk:

```dart
await File('data.bin')
    .openRead()
    .transform(xchacha.encryptor(nonce: nonce))
    .pipe(File('data.bin.enc').openWrite());
```

An encryptor can be used once. A second use throws
`StateError: Bad state: The nonce of this encryptor was already used`. A
decryptor can be used again, each message from the same nonce and counter.

## Never reuse a nonce

Two messages under one key and one nonce are encrypted with the same
keystream, so the XOR of the two ciphertexts is the XOR of the two
messages, and knowing one message reveals the other. Pick a new nonce for
every message, at random with XChaCha20 or XSalsa20, or from a counter
that never repeats under the key.

Keep the keys of these ciphers apart from those of their AEADs. Under one
key and nonce, the ChaCha20 keystream starts with the one-time Poly1305 key
of `ChaCha20Poly1305`, and its later bytes encrypt the AEAD's message.
XChaCha20 and `XChaCha20Poly1305` share a keystream in the same way, and so
do XSalsa20 and `XSalsa20Poly1305`. A known message encrypted here gives
that key away, and with it the power to forge the AEAD's messages.

## XOR

`XOR(key)` XORs the message with the key, repeated as often as it needs.
It is not for security, only for basic obfuscation of data.

```dart
final xor = XOR(toUtf8('key'));
xor.encrypt(toUtf8('hello')); // 030015070a
```

An empty key throws `Invalid argument (key): must not be empty: 0`. Its
`encryptor()` and `decryptor()` can be used again, each message from the
start of the key, and `dispose()` zeroes its copy of the key.

## Nonce helpers

`Nonce`, `Nonce64` and `Nonce128` build nonces and IVs. Each holds its
`bytes`, which you pass to a cipher, and prints as hex:

```dart
Nonce64.random(); // 8 random bytes
Nonce128.random(); // 16 random bytes
Nonce.random(24).bytes; // 24 random bytes, for XChaCha20
Nonce64.int64(1).hex(); // 0100000000000000, little-endian
Nonce64.int64(1).reverse().hex(); // 0000000000000001
Nonce128.int64(1, 2).hex(); // 01000000000000000200000000000000
```

`Nonce64` and `Nonce128` take exactly 8 and 16 bytes:
`Nonce64.hex('0102')` throws
`Invalid argument (data): length must be 8 bytes: 2`. `Nonce(data, size)`
pads short data with zeros and cuts long data. A 16-byte Salsa20 nonce,
for example, is `[...nonce8, ...Nonce64.int64(5).bytes]`, which gives the
same keystream as `nonce: nonce8, counter: 5`.

## Next

- [Authenticated encryption](authenticated-encryption.md): the Poly1305
  AEADs, which add a tag to these ciphers.
- [Nonces and limits](nonces-and-limits.md): how to keep a nonce from
  repeating, and every limit.
- [Block cipher modes](block-cipher-modes.md): AES-CTR, the block cipher
  form of a stream cipher.

[All guides](README.md) · Next: [Key encapsulation](key-encapsulation.md)
