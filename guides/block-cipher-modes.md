# Block cipher modes

A block cipher encrypts one block of 16 bytes, or 8 for Blowfish, under a
key. A mode chains blocks so that the cipher can encrypt a message of any
length. This guide covers AES, Blowfish and Twofish, each of their modes,
the IV that every call takes, padding, text and streams, what these modes
do not protect, AES-FF1, which encrypts numbers into numbers, AES key
wrap, and AES-CMAC, which makes a tag for a message it does not encrypt.

Apart from key wrap, none of these modes has a tag, so a changed
ciphertext decrypts to changed data without an error. For new data, use an
authenticated mode such as `AES(key).gcm()`, which
[Authenticated encryption](authenticated-encryption.md) covers. Use the
modes here to read or write a format that names one.

## Make a mode

`AES(key)` takes a key of 16, 24 or 32 bytes and computes its round keys
once. Every mode made from it shares them, and every call takes its own
IV. This is the first block of the CBC example in NIST SP 800-38A, F.2.1:

```dart
final aes = AES(fromHex('2b7e151628aed2a6abf7158809cf4f3c'));
final cbc = aes.cbc(padding: Padding.none);
final iv = fromHex('000102030405060708090a0b0c0d0e0f');
final block = fromHex('6bc1bee22e409f96e93d7e117393172a');
final cipherText = cbc.encrypt(block, iv: iv);
// 7649abac8119b246cee98e9b12e9197d
cbc.decrypt(cipherText, iv: iv); // the block again
aes.dispose();
```

For CBC, PCBC, IGE and CFB, make a new random IV for each message, such as
`randomBytes(16)` from `package:cipherlib/random.dart`, and send it with the
ciphertext. A key or IV of the wrong length throws an `ArgumentError` that
names it, such as `Invalid argument (iv): length must be 16 bytes: 8`.
`dispose()` zeroes the round keys, and every later call on the object, or
on a mode or converter made from it, throws
`StateError: Bad state: The cipher is disposed`.

## The modes

| Mode | Made by              | Class     | Each call takes                   | Padding |
| ---- | -------------------- | --------- | --------------------------------- | ------- |
| ECB  | `aes.ecb()`          | `AESECB`  | no IV                             | yes     |
| CBC  | `aes.cbc()`          | `AESCBC`  | a 16-byte IV                      | yes     |
| PCBC | `aes.pcbc()`         | `AESPCBC` | a 16-byte IV                      | yes     |
| IGE  | `aes.ige()`          | `AESIGE`  | a 32-byte IV, or 16 bytes         | yes     |
| CTR  | `aes.ctr()`          | `AESCTR`  | a 16-byte IV: nonce, then counter | no      |
| CFB  | `aes.cfb(sbyte: 16)` | `AESCFB`  | a 16-byte IV                      | no      |
| OFB  | `aes.ofb(sbyte: 16)` | `AESOFB`  | a 16-byte IV                      | no      |
| XTS  | `AES.xts(key)`       | `AESXTS`  | a 16-byte tweak or a sector       | no      |

- **ECB** encrypts each block alone, so equal blocks give equal ciphertext
  and the shape of the data shows through. Do not use it for new data.
- **CBC** XORs each block with the ciphertext block before it, the first
  with the IV, then encrypts it. **PCBC** also XORs in the plaintext block
  before it, so a change spreads to every later block.
- **IGE** also XORs the plaintext block before it into the output, so one
  changed bit of ciphertext garbles every later block. A 16-byte IV stands
  for a 32-byte one that ends in 16 zeros.
- **CTR** XORs the message with encrypted counter blocks, so `encrypt` and
  `decrypt` do the same. The IV ends in a big-endian counter of
  `counterBits` bits, 64 by default, from 1 to 128.
- **CFB** and **OFB** turn AES into a stream cipher in segments of `sbyte`
  bytes, 1 to 16. `cfb8()`, `cfb64()` and `cfb128()` use 1, 8 and 16 bytes,
  and so do the `ofb` ones. CFB feeds the ciphertext back into the cipher,
  which makes it self-synchronizing; OFB feeds back its own output.

## Padding

ECB, CBC, PCBC and IGE work in whole blocks, so they pad the last one.
PKCS#7 is the default, and `padding:` picks another:

```dart
aes.cbc().encrypt(toUtf8('Hello'), iv: iv).length; // 16
aes.cbc().encrypt(List.filled(16, 0), iv: iv).length; // 32, a block of pad
aes.cbc(padding: Padding.none).encrypt(toUtf8('Hello'), iv: iv);
// StateError: Bad state: Invalid input size
```

| Padding         | `name`      | The pad                                               |
| --------------- | ----------- | ----------------------------------------------------- |
| `Padding.pkcs7` | `PKCS7`     | n bytes of value n; a whole block when none is needed |
| `Padding.pkcs5` | `PKCS5`     | PKCS#7 for 8-byte blocks only, so for Blowfish        |
| `Padding.ansi`  | `ANSI`      | zeros, then a byte with the count (ANSI X9.23)        |
| `Padding.byte`  | `Byte`      | `0x80`, then zeros (ISO/IEC 7816-4)                   |
| `Padding.zero`  | `Zero`      | zeros; a message that ends in zeros loses them        |
| `Padding.none`  | `NoPadding` | none; the message must be whole blocks                |

A mode's `name` shows its padding, such as `AES/CBC/PKCS7`. A pad of your
own extends `Padding` with `name`, `pad` and `getPadLength`, and decryption
reads it from the last block only. A wrong pad throws
`StateError: Bad state: Invalid padding`, and `Padding.pkcs5` on AES throws
`Block must be exactly 64-bit`.

## Text and streams

`encryptString` encodes the text as UTF-8, or the `Charset` from
`package:cipherlib/codecs.dart` that you pass as `encoding:`.
`decryptString` takes the ciphertext bytes and returns the text:

```dart
final box = cbc.encryptString('Grüße', iv: iv);
cbc.decryptString(box, iv: iv); // Grüße
```

`encryptor` and `decryptor` return a `Converter<List<int>, List<int>>`, so a
file streams through without being read into memory:

```dart
await File('data.bin')
    .openRead()
    .transform(cbc.encryptor(iv: iv))
    .pipe(File('data.bin.enc').openWrite());
```

The output is what one `encrypt` of the whole data gives. In a padded mode,
each chunk gives the whole blocks it completes, and the padded last block
comes when the stream ends. CTR, CFB and OFB give one output chunk for each
input chunk.

An encryptor that takes an IV encrypts one message. A second use throws
`StateError: Bad state: The IV of this encryptor was already used`, because
one IV must not encrypt two messages. A decryptor can be used again, and so
can the encryptors of ECB and XTS.

## What these modes do not protect

- **Changes.** Flip a bit of CTR ciphertext and the same bit of the message
  flips:

  ```dart
  final box = ctr.encryptString('pay 100 coins', iv: iv);
  box[4] ^= 0x08;
  ctr.decryptString(box, iv: iv); // pay 900 coins
  ```

- **Padding errors.** If an attacker can send you CBC ciphertexts and learn
  whether `Invalid padding` was thrown, from an error message, a status code
  or the time a reply takes, they can decrypt the data. This is a padding
  oracle.
- **Patterns.** Under ECB, two equal 16-byte blocks give two equal
  ciphertext blocks.
- **A repeated IV.** CTR and OFB under one IV encrypt two messages with the
  same keystream, and CBC, PCBC, IGE and CFB show where they start the same.
- **Long messages.** CTR refuses a message of more than 2^`counterBits`
  blocks, where its keystream would repeat. With `ctr(counterBits: 8)`, a
  message of 4097 bytes throws
  `Invalid argument (message): longer than 2^8 blocks of the counter: 4097`.
- **Timing.** The pure-Dart AES uses table lookups, which are not
  guaranteed to run in constant time. Weigh that where cache-timing side
  channels matter.

## XTS for storage

XTS encrypts a data unit, such as a disk sector. The output is as long as
the input, and the same data under the same tweak always gives the same
ciphertext. `AES.xts(key)` takes 32 or 64 bytes, two AES-128 or AES-256 keys
whose halves must differ. This is vector 2 of IEEE 1619:

```dart
final xts = AES.xts(fromHex(
    '1111111111111111111111111111111122222222222222222222222222222222'));
xts.encrypt(fromHex('44' * 32), sector: 0x3333333333);
// c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0
```

Pass exactly one of `tweak:` (16 bytes) or `sector:`, the tweak as a
little-endian number; on the web a sector is exact up to 2^53. A unit is
16 bytes to 2^20 blocks (16 MiB). XTS has no tag either.

## FF1 for numbers and codes

FF1 encrypts a string of numerals into another of the same length, so a
card number, an account number or a code encrypts into a value that fits
the same field. `aes.ff1()` gives an `AESFF1` (NIST SP 800-38G). This is
sample 2 of NIST's FF1 examples:

```dart
final ff1 = AES(fromHex('2b7e151628aed2a6abf7158809cf4f3c')).ff1();
final tweak = fromHex('39383736353433323130');
ff1.encryptString('0123456789', tweak: tweak); // 6124200773
ff1.decryptString('6124200773', tweak: tweak); // 0123456789
```

- **Numerals.** `ff1(radix: r)`, 2 to 256, takes numerals as bytes below
  r: `encrypt` and `decrypt` return as many in a `Uint8List`.
  `encryptString` and `decryptString` read text through an alphabet: the
  first r digits for a radix up to 10, 10 by default, or the characters of
  `ff1(alphabet: '0123456789abcdefghijklmnopqrstuvwxyz')`, which are the
  numerals 0, 1, 2 and on. Pass a radix or an alphabet, not both. A
  numeral not below the radix, or a character not in the alphabet, throws
  an `ArgumentError`.
- **Length.** A message is `minLength` to 4096 numerals. `minLength` is the
  shortest length with a million possible values: 6 decimal digits, 20
  bits, or 4 characters of base 36. A shorter one throws
  `Invalid argument (text): length must be from 6 to 4096 numerals: 5`.
  FF1 over fewer values can be read from enough of their ciphertexts, so
  the draft of SP 800-38G Rev. 1 sets this floor.
- **The tweak.** Each call takes a tweak of any length, empty by default,
  that changes the output. It need not be secret or unique: use what both
  sides know, such as the name of the field or the digits left in the
  clear, so that equal values in different places encrypt differently.
- **Deterministic, with no tag.** The same numerals under the same key and
  tweak always encrypt the same, so whoever sees the ciphertexts sees which
  are equal. A changed ciphertext decrypts to other numerals, without an
  error. Where the field can hold more bytes, use an authenticated mode.
- **Ten rounds.** Each call runs AES at least 11 times, and more for long
  messages and tweaks, so FF1 is made for short values, not bulk data.
- **Timing.** Beside AES's table lookups, FF1 divides numbers made from
  the message with the CPU's division, which on many processors takes
  longer for some values. It is not constant-time.

## Key wrap

A key wrap encrypts a key, the key data, under another key, the
key-encryption key (KEK), so that it can be stored or sent beside the data
it protects. `aes.kw()` gives an `AESKW` (RFC 3394) and `aes.kwp()` an
`AESKWP` (RFC 5649), both as NIST SP 800-38F defines them. This is the
first example of RFC 3394, section 4.1:

```dart
final kw = AES(fromHex('000102030405060708090a0b0c0d0e0f')).kw();
final wrapped = kw.wrap(fromHex('00112233445566778899aabbccddeeff'));
// 1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5
kw.unwrap(wrapped); // the key data again
```

| Class    | Key data                           | Wrapped                               |
| -------- | ---------------------------------- | ------------------------------------- |
| `AESKW`  | a multiple of 8 bytes, at least 16 | 8 bytes longer                        |
| `AESKWP` | 1 to 4294967295 bytes              | rounded up to a multiple of 8, plus 8 |

- **Checked.** `unwrap` checks an 8-byte value that `wrap` puts in front,
  and for KWP the length and the zero pad. A changed byte, a wrong key, or
  a length `wrap` never gives throws
  `AuthenticationException: Message authentication check failed`, the same
  for every failure, after the same work for any input of that length. A
  length `wrap` cannot take
  throws an `ArgumentError`, such as
  `Invalid argument (keyData): length must be a multiple of 8 bytes, at least 16: 20`.
- **No nonce.** The same key data under the same KEK always wraps to the
  same bytes. That reveals nothing for keys, which are random, but shows a
  repeat of anything else, so wrap only keys and other random secrets.
- **KW or KWP.** The two give different output for the same key data, so
  use the one the format names. KWP is the one for a key whose length is
  not a multiple of 8, such as a private key in an encoding.
- **8 bytes.** RFC 3394 also lets KW wrap 8 bytes of key data in one AES
  block. SP 800-38F does not, so `AESKW` refuses it; use KWP.
- **Many steps.** Each wrap runs AES 6 times per 8 bytes of key data, so
  it is made for keys, not bulk data.

## CMAC

CMAC makes a tag, a message authentication code (MAC), that shows a
message is unchanged and came from a holder of the key. It encrypts
nothing. `aes.cmac()` gives an `AESCMAC` (RFC 4493), as NIST SP 800-38B
defines it; it is also called OMAC1. This is the second example of
RFC 4493, section 4:

```dart
final cmac = AES(fromHex('2b7e151628aed2a6abf7158809cf4f3c')).cmac();
final message = fromHex('6bc1bee22e409f96e93d7e117393172a');
final tag = cmac.sign(message);
// 070a16b46b4d4144f79bdd9dd04a287c
cmac.verify(tag.bytes, message); // true
```

- **A MAC of hashlib.** `AESCMAC` works as hashlib's HMAC does: `sign`
  and `verify` take a whole message, `createSink` takes one in chunks,
  `bind` a stream, and `string` a text as UTF-8. `verify` rejects a tag of
  the wrong length and compares all bytes of a correctly sized tag. Dart
  does not guarantee [constant execution time](secrets-and-memory.md#timing).
- **Tag size.** `cmac(tagSize: n)` keeps the first n bytes, 4 to 16.
  Another size throws
  `RangeError (tagSize): Invalid value: Not in inclusive range 4..16: 3`.
  A guess passes a tag of n bytes once in 2^(8n) tries, so keep 16 unless
  a protocol fixes a shorter one, as AES-CMAC-96 (RFC 4494) does with 12.
- **No nonce.** The same message under the same key always gives the same
  tag, and a message sent again with its tag passes again. Where a replay
  matters, put a counter or a time in the message.
- **A key for CMAC alone.** CMAC's subkeys follow from AES of a zero
  block, and any other mode under the same key can give that away: ECB or
  CTR of zero bytes, or GCM, whose hash key it is, after a repeated nonce.
  With the subkeys and one tag, anyone can make a message that passes.
  EAX runs CMAC under its own key, so CMAC under an EAX key makes EAX
  tags. OCB takes two of its offsets from the same subkeys, so with them
  anyone can swap blocks of an OCB message unnoticed.
- **Subkeys.** The first `cmac()`, `eax()` or `ocb()` derives two subkeys
  from the key. The `AES` object keeps them beside its round keys, and
  `aes.dispose()` zeroes them; `cmac.dispose()` does nothing.
- **One AES step per 16 bytes,** about the speed of CBC.

## Blowfish and Twofish

`Blowfish(key)` takes 4 to 56 bytes and `Twofish(key)` 16, 24 or 32. Each
has `ecb()`, `cbc()` and `ctr()`, with the classes `BlowfishECB`,
`BlowfishCBC`, `BlowfishCTR`, `TwofishECB`, `TwofishCBC` and `TwofishCTR`,
which work as the AES modes do. Blowfish has 8-byte blocks, so its IV is 8
bytes and its `counterBits` 1 to 64. Under an all-zero 8-byte key,
`ecb(padding: Padding.none)` encrypts a zero block to `4ef997456198dd78`,
the first of Eric Young's Blowfish test vectors.

Its 64-bit block makes Blowfish unfit for large amounts of data under one
key: change the key well before 2^32 blocks (32 GiB). Use AES for new data.
Twofish, an AES finalist, has 16-byte blocks like AES.

## Next

- [Authenticated encryption](authenticated-encryption.md): AES-GCM,
  AES-CCM, AES-GCM-SIV, AES-SIV, AES-EAX and AES-OCB add the tag these
  modes lack.
- [Large data and files](large-data.md): files checked chunk by chunk.
- [Nonces and limits](nonces-and-limits.md): every length limit and its
  error.

[All guides](README.md) · Next: [Stream ciphers](stream-ciphers.md)
