# Performance and platforms

cipherlib is tuned for the Dart VM first, and runs the same code, with the
same output, on the web. This guide says what a call costs, how a stream
compares with one call, how the platforms differ, and how to measure your
own case. [BENCHMARK.md](../BENCHMARK.md) has the full tables, measured on
the VM with native (AOT) code, against PointyCastle, cryptography and
pqcrypto.

## Make a keyed object once

A cipher does work when you make it, before it encrypts a byte. `AES`
computes its round keys, its first `gcm()` the GHASH table, its first
`cmac()`, `eax()` or `ocb()` the CMAC subkeys, and its first `eax()` the
three blocks that start its OMACs; `AES.siv` computes the round keys of
both its halves, the CMAC subkeys and the CMAC of a zero block; `Blowfish`
and `Twofish` compute their key-dependent S-boxes. The object keeps them,
and every call and every mode made from it shares them. For many messages
under one key, make the object once:

```dart
final gcm = AES(key).gcm(); // round keys and GHASH table, once
final boxes = [for (final message in messages) gcm.seal(message)];
```

BENCHMARK.md makes a new cipher for each message, so its columns for short
messages include that work. Per byte, 32-byte messages cost four to five
times as much as 1 MB ones with ChaCha20 or AES-128 in CBC, and more than a
hundred times as much with Blowfish, whose key schedule is the slowest.

Some work comes with each message by design:

- XChaCha20 and XSalsa20 derive a key from each nonce, so they are slower
  than ChaCha20 and Salsa20 on short messages, and as fast on large ones.
- The Poly1305 AEADs make a one-time Poly1305 key for each message.
- AES-GCM-SIV derives its keys, and builds its POLYVAL table, for each
  nonce.
- AES-SIV runs CMAC over the additional data, and over the nonce, for each
  message, before it runs CMAC over the message.
- AES-EAX runs CMAC over the nonce, and over the additional data, for each
  message, beside the CMAC of its ciphertext.
- AES-OCB runs AES over the nonce for each message, and works out the
  offsets it needs: one more for each doubling of its length in blocks.
- A `sealer` or `opener` derives a stream key with HKDF, and sets up a
  cipher with it, for each stream.

## Relative speeds

On large data, from BENCHMARK.md:

- ChaCha20, XChaCha20, Salsa20 and XSalsa20 run at about the same speed,
  the fastest ciphers here apart from `XOR`.
- Their Poly1305 AEADs run at about 0.7 times the speed of the cipher
  alone.
- ChaCha20-Poly1305 runs at more than twice the speed of AES-GCM.
- AES-GCM runs at about half the speed of AES-CTR, as GHASH adds a
  multiplication for each block. AES-CCM, AES-SIV and AES-EAX run AES
  twice for each block, once for their MAC and once to encrypt. AES-OCB
  runs it once for both, and adds only XORs, so it comes close to AES-CTR.
- CFB and OFB with 8-byte segments, as BENCHMARK.md measures them, run AES
  twice for each 16 bytes, at about half the speed of CTR.
- AES-256, with 14 rounds to AES-128's 10, runs at about three quarters of
  its speed.
- Twofish and Blowfish are about as fast as AES-128 in ECB at 1 MB. Their
  key setup makes them slow on short messages under a new key.

Against the other packages, cipherlib is the fastest in every row of
BENCHMARK.md: for example about 6 times as fast as cryptography and 7 times
as fast as PointyCastle in ChaCha20-Poly1305, about 4.5 times cryptography
and more than 50 times PointyCastle in AES-128-GCM, and about 9 times
pqcrypto in ML-KEM-768. AES in CBC on 1 MB is the closest race, a few
percent ahead of cryptography.

## Streams cost what one call costs

A converter handles each chunk of a stream as it comes, and holds back at
most a block or two, or one 64 KiB chunk for `sealer` and `opener`, so its
memory stays the same whatever the size of the stream:

- The stream ciphers, CTR, CFB and OFB, and the `encryptor` of AES-GCM and
  the ChaCha AEADs give one output chunk for each input chunk, as long as
  the input. An `encryptor` adds the tag at the end.
- ECB, CBC, PCBC and IGE give, for each input chunk, the whole blocks it
  completes, and the padded last block when the stream ends.
- `sealer` and `opener` give whole 64 KiB chunks, each once the next byte
  shows it is not the last.

```dart
final input = [Uint8List(10), Uint8List(70000), Uint8List(3)];
final sizes = await Stream<List<int>>.fromIterable(input)
    .transform(ChaCha20(key).encryptor(nonce: nonce))
    .map((chunk) => chunk.length)
    .toList(); // [10, 70000, 3]
```

The same input gives `[70000, 16]` through the `encryptor` of
`AES(key).cbc()`, and `[65568, 4493]` through a `sealer`: the salt and the
first chunk, then the rest of the data with its tag.

A stream runs at about the speed of one call over the same data, as the
[CHANGELOG](../CHANGELOG.md) of 0.10 reports: as fast in the AES modes ECB,
CBC, PCBC, IGE, XTS and GCM, within 5% in CTR, CFB and OFB, and as fast for
the ChaCha and Salsa ciphers and their AEADs. `File.openRead` reads 64 KiB
at a time, one whole chunk of a `sealer`. A `sealer` adds a 16-byte tag to
each 64 KiB chunk, and an HKDF and a cipher setup to each stream.

## The web

dart2js compiles to JavaScript, where every number is a double: an integer
is exact up to 2^53, and the bitwise operators work on 32 bits. cipherlib's
ciphers work on 32-bit words, so they run the same code on the VM and the
web, with the same output, and the tests run under node as well as on the
VM. What differs:

- The arithmetic of ML-KEM, of X25519 and of the curves of ECDH and ECDSA
  has a second implementation for the web, each an `arith_32bit.dart`,
  which a conditional import picks. They are the only code that is tuned
  for the web, and X-Wing and MLKEM1024-P384, built on them, run on them
  there.
- A few lines take another path under dart2js, chosen when the code is
  compiled.
- The `counter` of ChaCha20, XChaCha20, Salsa20 and XSalsa20, and the
  `sector` of AES-XTS, are exact only up to 2^53.
- One call or one stream chunk takes at most 4292870144 bytes, just under
  4 GiB, and throws an `ArgumentError` for more before any output: the
  bitwise operators would see only the low 32 bits of its length.
  [Nonces and limits](nonces-and-limits.md#length-limits) gives the error.

Speed on the web comes second: a change that makes the VM faster is taken
even when it makes the web slower, as long as the web stays correct. The
VM's ranking above may not hold in a browser, so measure there if speed
matters on the web.

## WebAssembly

dart2wasm compiles to WebAssembly, where an `int` has 64 bits as on the VM,
so the lines that differ under dart2js take the VM's path. ML-KEM, X25519
and the curves use the 32-bit arithmetic there too, as the conditional
import picks it on every platform with `dart:js_interop`, which dart2wasm
has. The tests run under dart2wasm as well.

## Measure your own case

Measure with your messages, on your target, in a release build: a JIT run
or a debug build does not show the speed of the app your users run. The
[microbench](https://pub.dev/packages/microbench) package, which makes
cipherlib's tables, runs a function on native code or in node and reports
its rate with an error margin. [Benchmarking](benchmarking.md) shows how
cipherlib uses it.

## Next

- [Architecture](architecture.md): how the code is laid out.
- [Benchmarking](benchmarking.md): run the benchmarks and add one.
- [Large data and files](large-data.md): `sealer` and `opener` on files.

[All guides](README.md) · Next: [Architecture](architecture.md)
