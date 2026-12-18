# Nonces and limits

Every cipher in cipherlib but ECB, XTS, key wrap and `XOR` takes a nonce or
an IV with each message, and under one key it must never take the same one
twice. AES-SIV takes one too, unless you make it without.
This guide shows what a repeated nonce gives away, how many random nonces a
key can take, when AES-GCM-SIV and AES-SIV help, and every limit on the
length of a message, with the error each one throws.

## One nonce, one message

A nonce need not be secret, but it must be new for each message under a
key. AES-GCM, AES-CCM, AES-EAX, CTR, OFB, and the ChaCha and Salsa ciphers
turn the key and the nonce into a keystream, and XOR the message with it. Two
messages under one nonce get the same keystream, so the XOR of their
ciphertexts is the XOR of the messages, and whoever knows one message can
read the other:

```dart
final gcm = AES(key).gcm();
final nonce = randomBytes(12);
final known = toUtf8('pay alice 10');
final c1 = gcm.encrypt(known, nonce: nonce);
final c2 = gcm.encrypt(toUtf8('pay bob 9000'), nonce: nonce);
final other = [for (var i = 0; i < 12; i++) c1[i] ^ c2[i] ^ known[i]];
fromUtf8(other); // 'pay bob 9000'
```

What a repeat gives away depends on the cipher:

| Cipher                                                           | What a nonce or IV used twice gives away                                         |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| AES-GCM                                                          | both messages, and anyone can forge tags under the key                           |
| ChaCha20-Poly1305, XChaCha20-Poly1305, XSalsa20-Poly1305         | both messages, and anyone can forge tags under that nonce                        |
| AES-OCB                                                          | equal blocks at the same place, and anyone can forge tags under the key          |
| AES-GCM-SIV, AES-SIV                                             | only whether the two messages, with their additional data, are the same          |
| AES-CCM, AES-EAX, CTR, OFB, and the raw ChaCha and Salsa ciphers | both messages                                                                    |
| CFB                                                              | where the messages start the same, and the XOR of the first segment that differs |
| CBC, PCBC, IGE                                                   | where the messages start the same, in whole blocks                               |

ECB and XTS take no nonce: the same data under the same key, and for XTS
the same tweak, always gives the same ciphertext. AES key wrap takes none
either, so the same key data under the same KEK always wraps to the same
bytes; that is why it wraps only keys and other random secrets. AES-CMAC,
which only makes a tag, takes none: the same message under the same key
always gives the same tag. Nor does AES-SIV made with `nonceSize: 0`: the
same message and additional data always give the same output.

A counter that never goes back makes a good nonce for the authenticated
ciphers, for CTR and OFB, and for the stream ciphers. CBC, PCBC, IGE and CFB
need more: an IV that no one can guess before it is used, as NIST SP 800-38A
asks for CBC and CFB. Make each one with `randomBytes`, such as
`randomBytes(16)` for AES.

## Random nonces from `seal`

`seal` and `sealString` pick a random nonce from a secure generator for
each message, and put it in front of the box:

```dart
final box = gcm.seal(toUtf8('hello'));
box.length; // 33: a 12-byte nonce, 5 bytes of ciphertext, a 16-byte tag
```

Random nonces can collide, and short ones sooner:

| Nonce    | Ciphers                                               | Random nonces under one key are safe for              |
| -------- | ----------------------------------------------------- | ----------------------------------------------------- |
| 24 bytes | XChaCha20-Poly1305, XSalsa20-Poly1305                 | about 2^80 messages, more than any program sends      |
| 12 bytes | AES-GCM, AES-CCM, AES-EAX, AES-OCB, ChaCha20-Poly1305 | about 2^32 messages, after which two may repeat       |
| 12 bytes | AES-GCM-SIV                                           | 2^32 messages of up to 8 GiB, or 2^48 of up to 32 MiB |
| 16 bytes | AES-SIV                                               | 2^48 messages, the most RFC 5297 advises under a key  |
| 16 bytes | AES-EAX                                               | about 2^48 blocks (4 PiB) in all its messages         |
| 15 bytes | AES-OCB                                               | 2^48 blocks (4 PiB) in all, the most RFC 7253 advises |

Before a key with 12-byte nonces seals that many messages, change the key,
or seal with `XChaCha20Poly1305` from the start.

A nonce shorter than 12 bytes, as in `ChaCha20Poly1305.original` or
`gcm(nonceSize: 8)`, is too short to pick at random, so `seal` throws an
`UnsupportedError`. Give such a cipher a counter instead, the next number
for each message, and store the counter before the box goes out, so that a
restart never gives out a number twice:

```dart
final aead = ChaCha20Poly1305.original(key);
final nonce = Nonce64.int64(41).bytes; // message number 41
toHex(nonce); // '2900000000000000'
final box = aead.encrypt(message, nonce: nonce);
aead.decrypt(box, nonce: nonce); // the message
```

`sealer` takes no nonce from you: each stream gets a random salt, which
derives a key for that stream alone, and its chunks count from 0 under it.
[The stream format](stream-format.md) gives the details.

## When to use AES-GCM-SIV

`AES(key).gcmSiv()` is for keys whose nonces might repeat: several writers
that share a key and pick nonces without each other, or a stored counter
that a restored backup could set back. Each nonce derives its own keys from
the key, and the tag, made from the whole message, starts the counter that
encrypts it. A repeated nonce then reveals only whether two messages are
the same:

```dart
final siv = AES(key).gcmSiv();
final a = siv.encrypt(toUtf8('pay alice 10'), nonce: nonce);
final b = siv.encrypt(toUtf8('pay alice 10'), nonce: nonce);
final c = siv.encrypt(toUtf8('pay bob 9000'), nonce: nonce);
toHex(a) == toHex(b); // true
toHex(a) == toHex(c); // false
```

It reads each message twice, once for the tag and once to encrypt it, and
derives new keys for each nonce, so it costs more than GCM. Because the tag
comes before any ciphertext, it has no `encryptor`; use `sealer` and
`opener` for large data. It takes a key of 16 or 32 bytes: `gcmSiv()` on a
24-byte key throws an `UnsupportedError`.

## When to use AES-SIV

`AES.siv(key)` resists a repeated nonce as AES-GCM-SIV does: its tag, made
from the whole message, starts the counter that encrypts it. It takes a key
of 32, 48 or 64 bytes, two AES keys, and derives no keys per nonce. Its
default nonce is 16 bytes, so random ones do not collide in practice; RFC
5297 advises at most 2^48 messages under one key.

With `nonceSize: 0` it takes no nonce, and the same message with the same
additional data always encrypts the same. That is the point where a value
must be found by its ciphertext, such as an email address in a database
column, and the cost everywhere else: anyone who sees the ciphertexts sees
which values are equal. Use the additional data to keep columns apart:

```dart
final lookup = AES.siv(key, nonceSize: 0);
final column = toUtf8('users.email');
final a = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
final b = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
toHex(a) == toHex(b); // true
```

`seal` and `open` need a nonce of 12 bytes or more, so with a shorter one,
or none, they throw an `UnsupportedError`. `sealer` and `opener` work with
any, as each stream gets a random salt.

## Length limits

Most limits sit where a counter would run out and its keystream repeat.
CCM's sits where its length field is full. Each call checks the length
before it gives any output, and throws an `ArgumentError` that names the
limit:

```dart
AES(key).ccm().encrypt(Uint8List(1 << 24), nonce: nonce);
// Invalid argument (message): longer than 16777215 bytes: 16777216
```

| Cipher or mode                                                   | Longest message                             | Longest additional data |
| ---------------------------------------------------------------- | ------------------------------------------- | ----------------------- |
| `gcm()`                                                          | 2^36 - 32 bytes (68719476704)               | no limit                |
| `gcmSiv()`                                                       | 2^36 bytes (68719476736)                    | 2^36 bytes              |
| `AES.siv(key)`                                                   | 2^35 bytes (34359738368)                    | no limit                |
| `eax()` of AES                                                   | no limit                                    | no limit                |
| `ocb()` of AES                                                   | no limit                                    | no limit                |
| `ccm()`                                                          | 2^(8 * (15 - nonceSize)) - 1 bytes          | 2^32 - 1 bytes          |
| `ChaCha20Poly1305`, `XChaCha20Poly1305`                          | 2^38 - 64 bytes (274877906880)              | no limit                |
| `ChaCha20Poly1305.original`                                      | no limit                                    | no limit                |
| `XSalsa20Poly1305`                                               | no limit                                    | takes none              |
| `sealer` of any of these                                         | 2^48 bytes (281474976710656) in one stream  | as for its cipher       |
| `ctr()` of AES, Twofish and Blowfish                             | 2^`counterBits` blocks                      |                         |
| `AES.xts(key)`                                                   | 2^20 blocks (16 MiB) in one data unit       |                         |
| `kw()` of AES                                                    | no limit                                    |                         |
| `kwp()` of AES                                                   | 2^32 - 1 bytes (4294967295) of key data     |                         |
| `ff1()` of AES                                                   | 4096 numerals, and at least `minLength`     |                         |
| `cmac()` of AES                                                  | no limit                                    |                         |
| `ChaCha20` with a 12-byte nonce, `XChaCha20` with 28             | the 64-byte blocks left in a 32-bit counter |                         |
| `ChaCha20`, `XChaCha20`, `Salsa20`, `XSalsa20` with other nonces | the 64-byte blocks left in a 64-bit counter |                         |

- A CCM nonce of 13 bytes allows 65535 bytes, 12 bytes (the default)
  16777215, 11 bytes 2^32 - 1, 10 bytes 2^40 - 1 and 9 bytes 2^48 - 1. With
  7 or 8 bytes the limit is past any list.
- AES-SIV adds to the low 32 bits of its counter, as RFC 5297, section
  5, allows, and stops at 2^35 bytes, before those bits could carry. Its
  full 128-bit counter would allow 2^132 bytes, more than any list holds.
- A CTR block is 16 bytes for AES and Twofish and 8 for Blowfish.
  `counterBits` is 64 by default; out of range, it throws a `RangeError`
  when you make the mode, such as
  `RangeError (counterBits): Invalid value: Not in inclusive range 1..128: 0`.
- An XTS data unit shorter than 16 bytes throws
  `StateError: Bad state: The message must be at least 16 bytes`.
- An `encryptor` or `sealer` throws at the chunk that crosses the limit,
  before that chunk's output.
- `decrypt`, `open`, `opener`, `unverifiedDecryptor` and key wrap's
  `unwrap` throw `AuthenticationException` for a ciphertext over the limit,
  since no encryption could have made it.
- On the web, under dart2js, one call or one stream chunk takes at most
  4292870144 bytes (2^32 - 2^21, just under 4 GiB), for every cipher and
  mode, decryption included, and so do the additional data and the
  `nonceSize` of AES-SIV and AES-EAX. A longer list throws before any
  output:
  `Invalid argument (message): longer than 4292870144 bytes, the most a call or chunk takes on the web: 4292870145`.
  A stream checks each chunk, so send larger data in smaller chunks.

Blowfish has a limit that no check enforces. Its 64-bit block makes two
equal ciphertext blocks likely after about 2^32 blocks (32 GiB) under one
key, and in CBC such a pair reveals the XOR of two message blocks. Change
the key well before that, and use AES, with its 16-byte blocks, for new
data.

## Encryptors that work once

An `encryptor` takes its nonce or IV when you make it, so it can encrypt
only one message. A second use throws a `StateError`:

```dart
final encryptor = AES(key).ctr().encryptor(iv: iv);
encryptor.convert(toUtf8('first'));
encryptor.convert(toUtf8('second')); // throws
// StateError: Bad state: The IV of this encryptor was already used
```

| Converter                                                                  | A second use                                           |
| -------------------------------------------------------------------------- | ------------------------------------------------------ |
| `encryptor` of `ChaCha20`, `XChaCha20`, `Salsa20` and `XSalsa20`           | throws: `The nonce of this encryptor was already used` |
| `encryptor` of `AESGCM`, `AESEAX`, `ChaCha20Poly1305`, `XChaCha20Poly1305` | throws: `The nonce of this encryptor was already used` |
| `encryptor` of CBC, PCBC, IGE, CTR, CFB and OFB                            | throws: `The IV of this encryptor was already used`    |
| `decryptor`, `unverifiedDecryptor`, `opener`                               | works                                                  |
| `encryptor` of ECB, XTS and `XOR`                                          | works                                                  |
| `sealer`                                                                   | works, with a new salt for each stream                 |

Make a new encryptor, with a new nonce, for each message.

## Next

- [Secrets in memory](secrets-and-memory.md): what cipherlib copies and
  zeroes, and what `dispose()` does.
- [The stream format](stream-format.md): the salt and chunk nonces of
  `sealer`.
- [Authenticated encryption](authenticated-encryption.md): `seal`,
  `encrypt` and their nonces.

[All guides](README.md) · Next: [Secrets in memory](secrets-and-memory.md)
