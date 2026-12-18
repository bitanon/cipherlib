# The stream format

`sealer` and `opener` write and read cipherlib's chunked stream format,
version 1, the same for every authenticated cipher that has them. This guide
gives the format byte by byte, precise enough to write a compatible reader or
writer in another language, with test vectors to check it against.

## Layout

A stream is a salt, then the data in sealed chunks:

```text
salt | chunk 0 | chunk 1 | ... | last chunk
```

| Part                     | Bytes        | Holds                                                |
| ------------------------ | ------------ | ---------------------------------------------------- |
| Salt                     | 16           | random bytes, new for each stream                    |
| Each chunk but the last  | 65,552       | 65,536 bytes of data, sealed with a 16-byte tag      |
| Last chunk               | 17 to 65,552 | 1 to 65,536 bytes of data, sealed with a 16-byte tag |
| Last chunk of empty data | 16           | the tag of no data                                   |

Data of `n` bytes takes `max(1, ceil(n / 65536))` chunks, so its stream is
`16 + n + 16 * chunks` bytes long: 32 bytes for empty data, 37 for 5 bytes,
65,568 for 65,536 bytes and 65,585 for 65,537. The stream holds nothing
else: no header, no version, no length and no nonce. The reader must know
the algorithm, the key and the additional data.

## Algorithms

| Name                 | Made by                  | Key bytes    | Nonce bytes | Each chunk is sealed by                                                       |
| -------------------- | ------------------------ | ------------ | ----------- | ----------------------------------------------------------------------------- |
| `AES-GCM`            | `AES(key).gcm()`         | 16, 24 or 32 | 12          | AES-GCM (NIST SP 800-38D): ciphertext, then tag                               |
| `AES-CCM`            | `AES(key).ccm()`         | 16, 24 or 32 | 12          | AES-CCM (RFC 3610): ciphertext, then tag                                      |
| `AES-GCM-SIV`        | `AES(key).gcmSiv()`      | 16 or 32     | 12          | AES-GCM-SIV (RFC 8452): ciphertext, then tag                                  |
| `AES-SIV`            | `AES.siv(key)`           | 32, 48 or 64 | 12          | AES-SIV (RFC 5297), the nonce after the additional data: tag, then ciphertext |
| `AES-EAX`            | `AES(key).eax()`         | 16, 24 or 32 | 12          | AES-EAX (Bellare, Rogaway and Wagner): ciphertext, then tag                   |
| `AES-OCB`            | `AES(key).ocb()`         | 16, 24 or 32 | 12          | AES-OCB (RFC 7253): ciphertext, then tag                                      |
| `ChaCha20-Poly1305`  | `ChaCha20Poly1305(key)`  | 32           | 12          | ChaCha20-Poly1305 (RFC 8439): ciphertext, then tag                            |
| `XChaCha20-Poly1305` | `XChaCha20Poly1305(key)` | 32           | 24          | libsodium's `crypto_aead_xchacha20poly1305_ietf`: ciphertext, then tag        |
| `XSalsa20-Poly1305`  | `XSalsa20Poly1305(key)`  | 32           | 24          | NaCl's `crypto_secretbox`: tag, then ciphertext                               |

The tag is always 16 bytes, and the nonce the size above, whatever
`nonceSize` and `tagSize` the object has. A GCM made with
`gcm(nonceSize: 8, tagSize: 12)` writes the same streams as `gcm()` under
the same key, and each opens the other's. `ChaCha20Poly1305.original` has no
`sealer` or `opener`: both throw an `UnsupportedError`.

## The stream key

Every chunk of a stream is sealed under a key derived for that stream alone:

```text
stream key = HKDF-SHA256(
  IKM  = the key of the object,
  salt = the 16-byte salt of the stream,
  info = "cipherlib/stream/v1/" followed by the name, in ASCII,
  L    = the length of the key of the object)
```

HKDF is RFC 5869, with SHA-256. For `XChaCha20Poly1305` the info is the 38
bytes of `cipherlib/stream/v1/XChaCha20-Poly1305`, and for a 16-byte AES key
the stream key is 16 bytes. The key of the object seals nothing itself.
Since the name is part of the info, the same key derives another stream key
under another algorithm, so a stream opens only with the algorithm that
sealed it.

## The chunk nonce

The nonce of a chunk is not written: the reader works it out from the
chunk's place. In a nonce of `N` bytes, 12 or 24:

| Bytes          | Hold                                                            |
| -------------- | --------------------------------------------------------------- |
| 0 to N - 6     | zeros                                                           |
| N - 5 to N - 2 | the number of the chunk, from 0, as a 32-bit big-endian integer |
| N - 1          | 1 for the last chunk, 0 for the others                          |

```text
chunk 0, more follow    000000000000000000000000
chunk 0, the last       000000000000000000000001
chunk 1, more follow    000000000000000000000100
chunk 2, the last       000000000000000000000201
```

A 24-byte nonce has 19 zeros before the same five bytes.

## Each chunk

A chunk is the one-shot encryption of its data by the algorithm, under the
stream key, the chunk nonce and the additional data: the ciphertext, then
the 16-byte tag, or for `AES-SIV` and `XSalsa20-Poly1305` the tag, then the
ciphertext. `AES-SIV` takes the additional data, then the chunk nonce, as
its list of associated data.

The additional data is the same bytes for every chunk, those given to
`sealer(aad:)` and `opener(aad:)`. Empty additional data and none are the
same. `XSalsa20-Poly1305` takes none.

## Writing a stream

1. Take 16 bytes from a secure random generator as the salt, new for every
   stream, and derive the stream key.
2. Write the salt.
3. Cut the data into chunks of 65,536 bytes. The last chunk holds what is
   left, 1 to 65,536 bytes: when the length of the data is a multiple of
   65,536, the last chunk is a whole one, with no empty chunk after it. Only
   empty data gives an empty chunk, as its only one.
4. Seal chunk `i` with the nonce of number `i`, flagged as the last for the
   last chunk, and write it.
5. Stop at 2^32 chunks: their numbers run from 0 to 0xFFFFFFFF, so a stream
   holds at most 2^48 bytes of data (256 TiB).

A writer that reads its data as a stream cannot tell which chunk is the last
until the data ends, so it holds back one whole chunk until one more byte, or
the end, arrives. cipherlib's `sealer` does so: given 65,536 bytes, then 1
byte, then the end, it gives out nothing, then the salt and chunk 0 (65,568
bytes), then the last chunk (17 bytes).

## Reading a stream

1. Read the 16-byte salt, and derive the stream key. A stream shorter than
   16 bytes fails.
2. Cut the rest into sealed chunks of 65,552 bytes. The last one holds what
   is left, so when the rest is a multiple of 65,552, the last chunk is a
   whole one.
3. Fail if the last sealed chunk is shorter than 16 bytes, if it is exactly
   16 bytes (an empty chunk) and not chunk 0, or if there are more than 2^32
   chunks.
4. Open chunk `i` with the nonce of number `i`, flagged as the last only for
   the last chunk. Fail if its tag does not match.
5. Give out the data of a chunk only once its tag matches, and once one more
   byte, or the end of the stream, has shown whether it was the last. A
   reader of a stream so holds back one sealed chunk.
6. After a failure, stop: refuse everything that follows, and treat what
   has gone out as incomplete.

cipherlib's `opener` follows these steps and throws `AuthenticationException`
at a failure, and at every call after one until it is closed. A chunk added
after `close()` throws a `StateError`, as in every cipherlib stream. Given
the salt and one whole sealed chunk, it gives out nothing; given one more
byte, the chunk's 65,536 bytes.

## What the rules catch

| Change to a stream                                       | Why the reader fails                                            |
| -------------------------------------------------------- | --------------------------------------------------------------- |
| A byte of a chunk changed                                | the chunk's tag does not match                                  |
| Two chunks swapped, or a chunk moved                     | each was sealed under its own number                            |
| The last chunk dropped, or the stream cut between chunks | the new last chunk was sealed as not the last                   |
| A chunk added after the last one                         | the old last chunk was sealed as the last                       |
| The stream cut inside a chunk                            | the cut chunk's tag does not match, or there is no room for one |
| Another salt, key, algorithm or additional data          | another stream key or another tag                               |

## Test vectors

Six streams of one chunk, each of the 5-byte message `hello`
(`68656c6c6f`) under the salt `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf`. The stream
is shown in its parts: the salt, then the chunk.

```text
ChaCha20-Poly1305
key         000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
aad         686561646572 ("header")
stream key  b254ee3f52983906403895e0532c1c7bd7a860c64e87a751878e9013642cf122
nonce       000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            f89da64a03                          ciphertext
            c3000c8bd959282355891210deb35894    tag

AES-GCM
key         000102030405060708090a0b0c0d0e0f
aad         686561646572 ("header")
stream key  27cc33dc0ef34af7b4acd8b85b821eed
nonce       000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            8d96e8450d                          ciphertext
            1cfb27bc35bf1b199be51c48d38b0fa5    tag

XSalsa20-Poly1305
key         000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
aad         none
stream key  f7d88fc5c4d06b8b101d430b1fc3cc3aa37f28bd62b5b965b6ad8d2603a8c87b
nonce       000000000000000000000000000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            1e6f76fdb24303feefb6beca5ae84e7e    tag
            a00316e1e8                          ciphertext

AES-SIV
key         000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
aad         686561646572 ("header")
stream key  f68cd1866c1a45be9bea2702e62ed039bd83046406bb6c1d1e5e9effec05e0f9
nonce       000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            c3f66c38e581fd90fb338cfc7c90e9cf    tag
            dd362e1efb                          ciphertext

AES-EAX
key         000102030405060708090a0b0c0d0e0f
aad         686561646572 ("header")
stream key  328ab3be12c200fd2d25361b5cf06710
nonce       000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            093d9ff9db                          ciphertext
            1adf3f7640c12a50f6987e435ee0fb5c    tag

AES-OCB
key         000102030405060708090a0b0c0d0e0f
aad         686561646572 ("header")
stream key  d980322059095fc379a45bf821bf7d01
nonce       000000000000000000000001
stream      a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
            bd8f83852e                          ciphertext
            2fb2a11729400fa838bf4bc3511279d1    tag
```

## How this guide was checked

The format on this page was checked against cipherlib, not copied from it:

- In Dart, data of 0, 1, 100, 65,535, 65,536, 65,537, 131,072 and 204,805
  bytes was sealed by every algorithm and key size above, by GCM and CCM
  objects with other nonce and tag sizes too, in one call and in uneven
  pieces. Each stream was then built again from its salt with `hkdf` and
  each algorithm's one-shot `encrypt`, as this page says. All 176 streams
  matched byte for byte, opened, and had the length above.
- A reader written in Python from this page alone, on the `cryptography`
  and PyNaCl packages, opened 60 of 60 streams that cipherlib sealed with
  all six algorithms, and refused one with its last chunk dropped and one
  with a bit flipped. Its writer made the test vectors above, and
  cipherlib's `opener` opens them.
- Each change in the table above was made to a stream, and cipherlib's
  `opener` refused it.
- `AES-SIV`, added later, was checked the same way. A Python reader on
  `cryptography`, written from this page, opened 144 of 144 streams that
  cipherlib sealed with every key size and nonce sizes 0, 12 and 16, at
  the lengths above, in one call and in uneven pieces. It refused each
  with a bit flipped, and each of more than one chunk with its last chunk
  dropped. Its writer
  made the `AES-SIV` vector above, which cipherlib's `opener` opens.
- `AES-EAX`, added later, was checked the same way. A Python reader on
  PyCryptodome, written from this page, opened 144 of 144 streams that
  cipherlib sealed with every key size, from objects of nonce and tag
  sizes 16 and 16, 12 and 12, and 8 and 4, at the lengths above, in one
  call and in uneven pieces. It refused each with a bit flipped, and each
  of more than one chunk with its last chunk dropped. Its writer made the
  `AES-EAX` vector above, which cipherlib's `opener` opens.
- `AES-OCB`, added later, was checked the same way. A Python reader on
  `cryptography`, written from this page, opened 144 of 144 streams that
  cipherlib sealed with every key size, from objects of nonce and tag
  sizes 15 and 16, 12 and 12, and 8 and 8, at the lengths above, in one
  call and in uneven pieces. It refused each with a bit flipped, and each
  of more than one chunk with its last chunk dropped. Its writer made the
  `AES-OCB` vector above, which cipherlib's `opener` opens.

The repository's `test/aead_chunked_contract.dart` builds streams by hand
from the one-shot `encrypt` in the same way, for every algorithm.

## A frozen format of cipherlib's own

Version 1 is frozen: a stream sealed by one release of cipherlib opens in
every later one. The salt, the info of the key derivation, the chunk size,
the 16-byte tag and the nonce change only with a new version string in the
info, such as `cipherlib/stream/v2/`.

The format is cipherlib's own, not a standard, and no other library reads
it unless it follows this page. It is not libsodium's `crypto_secretstream`
or any other chunked format. For data that another program reads with a
standard algorithm, use `encrypt`, or the single-tag `encryptor` that
[Large data and files](large-data.md) describes.

## Next

- [Performance and platforms](performance-and-platforms.md): what a stream
  costs against one call.
- [Large data and files](large-data.md): `sealer` and `opener` on files.
- [Nonces and limits](nonces-and-limits.md): every limit, the 2^48 bytes of
  a stream among them.

[All guides](README.md) · Next: [Performance and platforms](performance-and-platforms.md)
