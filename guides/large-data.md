# Large data and files

`seal` and `open` need the whole message in memory. For a file or a stream,
the authenticated ciphers have `sealer` and `opener`, which work in chunks
and check each one. AES-GCM, AES-EAX and the ChaCha AEADs also have
`encryptor` and `unverifiedDecryptor`, for data with a single tag that
another program reads or wrote. This guide shows both, and when to use each.

## Seal and open a file

`sealer` and `opener` return a `Converter<List<int>, List<int>>`, so the
stream of a file goes through `transform` and pipes into another file:

```dart
final aead = XChaCha20Poly1305(key);
await File('backup.tar')
    .openRead()
    .transform(aead.sealer())
    .pipe(File('backup.tar.enc').openWrite());

await File('backup.tar.enc')
    .openRead()
    .transform(aead.opener())
    .pipe(File('backup-copy.tar').openWrite());
```

If a read, write or authentication check fails, close the output file and
discard the partial copy. Only use the result after the stream succeeds.

For data in memory, `convert` does the same: `aead.sealer().convert(bytes)`.

The sealed data is a random 16-byte salt, then the data in chunks of 64
KiB, each with its own 16-byte tag. A file of 204,800 bytes (200 KiB) seals
to 204,880: the salt and four tags. Empty data seals to 32 bytes, the salt
and the tag of one empty chunk.

## Memory use

Between input events, the sealer holds up to 64 KiB of pending data and
the opener holds up to 64 KiB plus a 16-byte tag. Each input event can
complete several chunks. The converter allocates one output list for
all of them. For example, feeding the sealed form of a 1 MiB file to the
opener in one event produces 960 KiB at once, then 64 KiB at close.

To limit peak memory, read incrementally, bound the size of each input
event and consume output as it arrives.
Calling `convert` on a whole file or collecting all output in a list
requires memory proportional to the file size.

## Each chunk is checked before it comes out

A single tag can be checked only at the end of the message, so a stream
decrypted under one gives out bytes before it knows they are genuine. The
opener gives out a chunk only once its tag matches, and once the next byte,
or the end of the stream, shows whether it was the last. It throws
`AuthenticationException` when:

- a chunk was changed, or moved to another place;
- a chunk was added or taken away, or the stream was cut short, even at
  the boundary of a chunk;
- the key or the additional data is not the one that sealed the stream.

The chunks before the failure have gone out by then: when one byte of the
third chunk of the file above changed, the first two chunks, 131,072 bytes,
reached the output file. The output is the whole data only once the stream
ends cleanly, so delete it when the opener throws:

```dart
final out = File('backup-copy.tar');
try {
  await File('backup.tar.enc')
      .openRead()
      .transform(aead.opener())
      .pipe(out.openWrite());
} on AuthenticationException {
  await out.delete();
  rethrow;
}
```

## Many streams, and their limit

A sealer and an opener can each serve many streams. Each stream that a
sealer starts picks a new random salt, from which HKDF-SHA256 derives a key
for that stream alone, so the nonces of its chunks never repeat under one
key, and the same data sealed twice gives two different outputs.

A stream holds at most 2^32 chunks: 2^48 bytes, or 256 TiB. A sealer given
more throws an `ArgumentError`:

```text
Invalid argument (message): longer than 281474976710656 bytes: 281474976710657
```

`dispose()` stops a stream that is still running: its next chunk throws
`StateError: Bad state: The cipher is disposed`.

## Additional data

`sealer` and `opener` take additional data as `aad:`, which every chunk
authenticates, such as the name of the file:

```dart
final name = toUtf8('backup.tar');
final sealed = aead.sealer(aad: name).convert(data);
aead.opener(aad: name).convert(sealed); // the data
aead.opener().convert(sealed); // throws AuthenticationException
```

`XSalsa20Poly1305` takes no additional data here either.

## One format for every cipher

Every AEAD but `ChaCha20Poly1305.original` has `sealer` and `opener`: its
8-byte nonce does not fit the format, so both throw `UnsupportedError`. The
format is cipherlib's own, and the same whatever the `nonceSize` and
`tagSize` of the object. A CCM made with `nonceSize: 13` and `tagSize: 8`
seals chunks with a 12-byte nonce and a 16-byte tag, and `AES(key).ccm()`
opens them. The name of the algorithm goes into the key of the stream, so
a stream that `XChaCha20Poly1305(key)` sealed does not open with
`AES(key).gcm()` or `ChaCha20Poly1305(key)`.
[Stream format](stream-format.md) describes it byte by byte.

## Single-tag streams for other programs

`encryptor` and `unverifiedDecryptor` read and write what `encrypt` makes:
one message under one nonce, with one tag at the end. Use them for data
that another program reads or wrote that way, such as AES-GCM from Go or
OpenSSL:

```dart
final gcm = AES(key).gcm();
final nonce = randomBytes(12); // a new one for every message
await File('report.pdf')
    .openRead()
    .transform(gcm.encryptor(nonce: nonce))
    .pipe(File('report.pdf.gcm').openWrite());
```

The file holds the bytes of `gcm.encrypt(data, nonce: nonce)`: each
chunk's ciphertext as it comes, then the tag. The nonce is not in it, so
keep the nonce with the file. One nonce must never encrypt two messages, so
an encryptor works once, and a second use throws
`StateError: Bad state: The nonce of this encryptor was already used`.

**`unverifiedDecryptor` gives out the message before it checks the tag.**
It holds back only the last `tagSize` bytes, which may be the tag, and
throws `AuthenticationException` when the stream ends if the tag does not
match. By then the whole message is out: with one bit of the tag flipped,
all 204,800 bytes of the file above reached the output before the
exception. Use none of the output until the stream ends cleanly. Write it
to a temporary file, and give it its name only after that:

```dart
final part = File('report.pdf.part');
try {
  await File('report.pdf.gcm')
      .openRead()
      .transform(gcm.unverifiedDecryptor(nonce: nonce))
      .pipe(part.openWrite());
} on AuthenticationException {
  await part.delete();
  rethrow;
}
await part.rename('report.pdf');
```

Its `convert` checks the tag before it returns a byte, as `decrypt` does,
and it can be used again. For data that you encrypt yourself, use `sealer`
and `opener`.

These two need a cipher whose tag follows the ciphertext and whose MAC
reads the ciphertext. CCM needs the length of the message before its MAC
can start, AES-GCM-SIV and AES-SIV make their tag from the whole message
before they encrypt any of it, OCB's tag covers the message rather than
the ciphertext, and `XSalsa20Poly1305` puts its tag first:

| Cipher                      | `sealer`, `opener` | `encryptor`, `unverifiedDecryptor` |
| --------------------------- | ------------------ | ---------------------------------- |
| `XChaCha20Poly1305`         | yes                | yes                                |
| `ChaCha20Poly1305`          | yes                | yes                                |
| `ChaCha20Poly1305.original` | no                 | yes                                |
| `XSalsa20Poly1305`          | yes, without `aad` | no                                 |
| `AESGCM`                    | yes                | yes                                |
| `AESEAX`                    | yes                | yes                                |
| `AESCCM`                    | yes                | no                                 |
| `AESGCMSIV`                 | yes                | no                                 |
| `AESSIV`                    | yes                | no                                 |
| `AESOCB`                    | yes                | no                                 |

## Next

- [Stream format](stream-format.md): the chunked format, byte by byte.
- [Block cipher modes](block-cipher-modes.md) and
  [Stream ciphers](stream-ciphers.md): the converters of the ciphers
  without a tag.
- The runnable [sealer_example.dart](../example/sealer_example.dart).

[All guides](README.md) · Next: [Block cipher modes](block-cipher-modes.md)
