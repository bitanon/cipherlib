# _next_

X25519 key agreement (RFC 7748), ECDH and ECDSA on P-384, Ed25519
signatures (RFC 8032), ML-DSA and HashML-DSA post-quantum signatures (FIPS
204), the hybrid post-quantum KEMs X-Wing and MLKEM1024-P384, AES key wrap,
AES-CMAC, AES-SIV, AES-EAX, AES-OCB and AES-FF1 format-preserving
encryption.

- ✨ **New**
  - `AES.cmac()`: AES-CMAC (RFC 4493), as NIST SP 800-38B defines it, a
    message authentication code that encrypts nothing. `AESCMAC` is a MAC
    of `hashlib`, with `sign`, `verify`, `createSink` and `bind`, and a tag
    of 16 bytes or `tagSize` 4 to 16; `cmac(tagSize: 12)` is AES-CMAC-96
    (RFC 4494). It passes the RFC examples and every Wycheproof case.
  - `AES.eax()`: AES-EAX, the authenticated mode of Bellare, Rogaway and
    Wagner ([#3](https://github.com/bitanon/cipherlib/issues/3)), which
    encrypts in counter mode and makes its tag with CMAC. `AESEAX` is an
    `AEAD` with a nonce of 16 bytes, or `nonceSize` 1 or more, and a tag of
    16 bytes, or `tagSize` 4 to 16. Its tag covers the cipher text, so it
    also has `encryptor` and `unverifiedDecryptor`, and the stream format
    names it `AES-EAX`. It passes the paper's examples and every Wycheproof
    case.
  - `AES.ff1()`: AES-FF1 format-preserving encryption (NIST SP 800-38G)
    ([#13](https://github.com/bitanon/cipherlib/issues/13)), which encrypts
    numerals into numerals of the same length, such as a card number into
    another. `AESFF1` takes a `radix` of 2 to 256, with numerals as bytes,
    or an `alphabet` of 2 to 256 characters for `encryptString`, and a
    tweak in each call. A message is at most 4096 numerals, and at least
    enough for one million possible values (6 decimal digits), the floor of
    the draft of SP 800-38G Rev. 1. It passes NIST's samples, NIST's ACVP
    vectors and every Wycheproof case up to radix 256.
  - `AES.kw()` and `AES.kwp()`: AES Key Wrap (RFC 3394) and Key Wrap with
    Padding (RFC 5649), as NIST SP 800-38F defines them
    ([#14](https://github.com/bitanon/cipherlib/issues/14)). `AESKW` wraps
    key data of a multiple of 8 bytes, at least 16, and `AESKWP` any length
    from 1 byte; `unwrap` throws an `AuthenticationException` for a changed
    byte, a wrong key or a length `wrap` never gives. They pass the RFC
    examples and every Wycheproof case.
  - `AES.ocb()`: AES-OCB (RFC 7253), the one-pass authenticated mode that
    OpenPGP (RFC 9580) requires
    ([#5](https://github.com/bitanon/cipherlib/issues/5)). `AESOCB` is an
    `AEAD` with a nonce of 15 bytes, or `nonceSize` 1 to 15, and a tag of
    16 bytes, or `tagSize` 8 to 16. Its tag covers the message, so it has
    `sealer` and `opener` but no single-tag stream, and the stream format
    names it `AES-OCB`. It passes the RFC's samples and its iterated test
    for every key size and tag length, and gives the output of
    PyCryptodome and `cryptography`.
  - `AES.siv()`: AES-SIV (RFC 5297), for a key whose nonces might repeat,
    or that has none ([#2](https://github.com/bitanon/cipherlib/issues/2)).
    A repeated nonce reveals only whether two messages, with their
    additional data, are the same. `AESSIV` is an `AEAD` with a key of 32,
    48 or 64 bytes, its CMAC half first, and the 16-byte tag in front of
    the cipher text. `nonceSize: 0` makes it deterministic, with an empty
    nonce in each call. It takes one `aad`, not RFC 5297's list. `seal` and
    `open` need a nonce of 12 bytes or more; `sealer` and `opener` work with
    any, and the stream format names it `AES-SIV`. It passes the RFC
    examples and every Wycheproof case.
  - `ECDH.p384()`: elliptic-curve Diffie-Hellman on the NIST curve P-384
    (NIST SP 800-56A), the key agreement half of
    [#37](https://github.com/bitanon/cipherlib/issues/37). `keygen()` makes
    a `KeyPair`, at random or from a 56-byte seed as FIPS 186-5, appendix
    A.2.1, describes; `publicKey` gives the public key of a private one,
    and `sharedSecret` the 48-byte x-coordinate both sides agree on. Public
    keys are SEC 1 points, 97 bytes uncompressed or 49 compressed, and
    `sharedSecret` throws an `ArgumentError` for one that is not on the
    curve. It passes every Wycheproof case and gives the output of
    pyca/cryptography and PointyCastle.
  - `ECDSA.p384()`: ECDSA on P-384 with SHA-384 (FIPS 186-5), the
    signature half of [#37](https://github.com/bitanon/cipherlib/issues/37).
    It makes the key pairs of `ECDH.p384()`, and `publicKey` gives the
    public key of a private one. `sign` returns r then s, 96 bytes, or with
    `der: true` the DER encoding of X.509 and TLS. `verify` returns `false` for any signature that does
    not verify, or is not in the strict encoding of its form, and throws an
    `ArgumentError` for a public key that is not on the curve. Each nonce
    comes from the HMAC-DRBG of RFC 6979 with 48 random bytes added
    (section 3.6), so that neither a weak random generator nor a fault
    while signing gives the key away; `deterministic: true` is plain RFC
    6979. It passes the RFC 6979 examples and every Wycheproof case, in
    DER and in r-then-s form, and gives the signatures of pyca/cryptography
    and PointyCastle.
  - `Ed25519` and `Ed25519ph`: EdDSA on edwards25519 (RFC 8032, FIPS
    186-5) ([#43](https://github.com/bitanon/cipherlib/issues/43)), with
    Ed25519ctx for a `context` of 1 to 255 bytes. Keys are 32 bytes and
    signatures 64; `sign` and `publicKey` also take the 64-byte private key
    of libsodium, Go and OpenSSH, and check its public half. Signing is
    deterministic, as RFC 8032 defines it; `deterministic: false` adds 32
    random bytes to the nonce. `Ed25519ph` signs the SHA-512 digest, with
    `signDigest` and `verifyDigest` for a digest made elsewhere. `verify`
    takes libsodium's rules: canonical encodings, no point of small order
    and the cofactored check. It returns `false` for any signature that
    does not verify, and throws an `ArgumentError` for a public key it
    refuses. It passes the RFC examples, every Wycheproof case, NIST's ACVP
    vectors and libsodium's row of the ed25519-speccheck table, and gives
    the signatures of OpenSSL 3.5 and `cryptography`. On the VM it runs at
    24-36x the speed of `cryptography`.
  - `HashMLDSA`: HashML-DSA, the pre-hash form of ML-DSA (FIPS 204,
    section 5.4), as `HashMLDSA.dsa44(sha512)`, `dsa65` and `dsa87`
    ([#26](https://github.com/bitanon/cipherlib/issues/26)). It takes any of
    the twelve hashes NIST tests it with: SHA-224, SHA-256, SHA-384,
    SHA-512, SHA-512/224, SHA-512/256, the four SHA-3, SHAKE128 and
    SHAKE256. It extends `MLDSA`, with the same keys: `sign` and `verify`
    hash the message, and `signDigest` and `verifyDigest` take a digest made
    elsewhere. Another hash throws an `ArgumentError` when it signs,
    verifies or gives its name. It passes NIST's ACVP vectors for every set
    and hash, and gives the signatures of `pqcrypto`.
  - `KeyPair` and `SignatureBase`: `KeyPair` holds the private and public
    key that `X25519`, `ECDH`, `ECDSA`, `Ed25519` and `MLDSA` make.
    `SignatureBase`, which `ECDSA`, `Ed25519` and `MLDSA` extend, declares
    `keygen`, `publicKey`, `sign`, `verify` and the sizes, so code that
    takes one works with any signature scheme.
  - `MLDSA`: ML-DSA (FIPS 204), the post-quantum signature that NIST made
    of CRYSTALS-Dilithium, in its three sets `MLDSA.dsa44()`, `dsa65()` and
    `dsa87()` ([#26](https://github.com/bitanon/cipherlib/issues/26)).
    `keygen` makes a `KeyPair`, at random or from a 32-byte seed, whose
    private key is the expanded form of FIPS 204, and `sign` and `verify`
    take a `context` of up to 255 bytes. Each signature mixes in 32 random
    bytes, the hedged form of FIPS 204; `deterministic: true` leaves them
    out. `verify` returns `false` for any signature that does not verify,
    and throws an `ArgumentError` for a public key of the wrong length. It
    passes NIST's ACVP vectors and every Wycheproof case that signs a
    message, and gives the keys and signatures of OpenSSL 3.5 and
    `pqcrypto`. On the VM it runs at about 15-20x the speed of `pqcrypto`.
  - `MLKEM1024P384`: the MLKEM1024-P384 hybrid KEM of
    draft-irtf-cfrg-concrete-hybrid-kems-04
    ([#38](https://github.com/bitanon/cipherlib/issues/38)), which joins
    ML-KEM-1024 and ECDH on P-384 as X-Wing joins ML-KEM-768 and X25519. It
    extends `KEMBase` like `MLKEM`, with a 32-byte seed as its decapsulation
    key. As the draft requires, `encaps` and `decaps` throw an
    `ArgumentError` for a P-384 half that is not a point on the curve. It
    passes the draft's test vectors and gives the output of the draft's
    reference implementation.
  - `XWing`: the X-Wing hybrid KEM of draft-connolly-cfrg-xwing-kem-11,
    which joins ML-KEM-768 and X25519 so that the shared secret stays safe
    while either holds. It extends `KEMBase` like `MLKEM`, with a 32-byte
    seed as its decapsulation key. It passes the draft's test vectors and
    those of the CFRG's MLKEM768-X25519, the same KEM. As in the draft, it
    does not refuse an X25519 point of small order, and `decaps` never
    throws for a cipher text of the right length.
  - `X25519`: Diffie-Hellman key agreement on Curve25519 (RFC 7748), the
    X25519 half of [#19](https://github.com/bitanon/cipherlib/issues/19).
    `keygen()` makes a `KeyPair`, `publicKey` gives the public key of a
    private one, and
    `sharedSecret` gives the 32 bytes both sides agree on. It throws an
    `ArgumentError` for a public key of small order, which would make the
    secret all zero. On the VM, `keygen` and `publicKey` run at about 18x
    the speed of the `cryptography` package's pure-Dart X25519, and
    `sharedSecret` at about 7x.
- ⚡ **Performance** (on the VM, against 0.10.0 on the same machine)
  - `MLKEM`: key generation, encapsulation and decapsulation are 1.28-1.43x
    faster at every size; ML-KEM-768 takes 37, 42 and 55 µs where it took
    49, 59 and 76. The output is the same: it passes every Wycheproof case
    of ML-KEM and the accumulated test of Go's crypto/mlkem.

# 0.10.0

A new API: keyed objects that take the nonce or IV in each call, AEADs that
check the tag before they return a byte, chunked streams for data of any
size, and AES-GCM-SIV. Counters no longer wrap, weak keys are refused, and
errors no longer hold your key.
[guides/migrating-to-0.10.md](guides/migrating-to-0.10.md) maps each 0.9
call to its 0.10 form, with the exact error texts.

- 💥 **Breaking Changes**
  - Every cipher is a keyed object that checks its key and computes its key
    schedule once, and takes the nonce, IV or tweak in each call. A mode
    shares the schedule of the `AES`, `Blowfish` or `Twofish` object it
    comes from, and takes the padding:
    `AES(key, padding).cbc(iv).encrypt(message)` ->
    `AES(key).cbc(padding: padding).encrypt(message, iv: iv)`,
    `ChaCha20(key, nonce, counter).convert(message)` ->
    `ChaCha20(key).encrypt(message, nonce: nonce, counter: n)`,
    `XOR(key).convert(message)` -> `XOR(key).encrypt(message)`, and
    `AES(key).xts(tweak).encrypt(unit)` ->
    `AES.xts(key).encrypt(unit, tweak: tweak)` (or `sector: n`).
    `encryptor()` and `decryptor()` return a
    `Converter<List<int>, List<int>>` whose stream pipes into an `IOSink`:
    `cipher.encryptor.bind(stream)` ->
    `stream.transform(cipher.encryptor(iv: iv))`. An encryptor with an IV
    or nonce encrypts one message, and a second use throws a `StateError`.
    `dispose()` zeroes the key and its schedule, and any later call throws
    `StateError('The cipher is disposed')`.
  - `ChaCha20Poly1305`, `XChaCha20Poly1305`, `XSalsa20Poly1305`,
    `AES(key).gcm()` and `AES(key).ccm()` implement the new `AEAD`
    interface, with the nonce and additional data in each call:
    `chacha20poly1305(message, key, nonce: nonce, aad: aad)` ->
    `ChaCha20Poly1305(key).encrypt(message, nonce: nonce, aad: aad)`, and
    `AES(key).gcm(iv, aad: aad, tagSize: t).encrypt(message)` ->
    `AES(key).gcm(nonceSize: iv.length, tagSize: t).encrypt(message, nonce: iv, aad: aad)`.
    `decrypt` checks the tag before it returns any byte, takes a detached
    tag as `tag:`, and throws `AuthenticationException` where 0.9 threw a
    `StateError`. `encryptDetached` returns `(:cipherText, :tag)`.
    `encryptString` and `decryptString` become `sealString` and
    `openString`; `sign`, `verify`, `signStream` and `verifyStream` are
    removed. GCM and CCM default to a 12-byte nonce and a 16-byte tag, where
    0.9's CCM drew 13 random bytes, which caps a message at 65,535 bytes.
    GCM's single-tag streams are `encryptor(nonce:, aad:)` and
    `unverifiedDecryptor(nonce:, aad:)`; CCM has none, as its MAC needs the
    message length first.
  - No counter wraps, so no keystream repeats. A call that would pass its
    limit throws an `ArgumentError` before any output, and a stream refuses
    the chunk that crosses it. The limits: 2^`counterBits` blocks for AES,
    Blowfish and Twofish CTR; the blocks the counter has left for ChaCha20,
    XChaCha20, Salsa20 and XSalsa20; 2^38 - 64 bytes for ChaCha20-Poly1305
    and XChaCha20-Poly1305, past which 0.9 wrapped the 32-bit block counter
    to block 0, which holds the Poly1305 key, so the key could be read from
    the output and tags forged; 2^36 - 32 bytes for AES-GCM, past which the
    counter reaches the block that masks the tag; and 2^20 blocks (16 MiB)
    for an AES-XTS data unit, as IEEE 1619 says. A `counter` past 32 bits
    with a 12- or 28-byte nonce throws a `RangeError`, where 0.9 kept its
    low 32 bits.
  - Raw `ChaCha20` and `XChaCha20` start at block 0, as libsodium and Go
    do. 0.9 started at 1 when given no counter, so pass `counter: 1` to
    decrypt that data. The counter is an `int`, where 0.9 took a
    `Nonce64`. Every key size and nonce length of the raw ciphers gives the
    output of 0.9 from the same counter.
  - The AEADs take only their standard forms, so this 0.9 data decrypts
    only with 0.9.x: a Poly1305 AEAD with a 16-byte key, a counter or
    another nonce length; `XSalsa20Poly1305`, which is now NaCl's
    `crypto_secretbox` byte for byte, tag first; the ChaCha20-Poly1305 with
    an 8-byte nonce, now `ChaCha20Poly1305.original(key)` in libsodium's
    original layout; AES-GCM with a tag under 12 bytes or an empty nonce,
    which Go's rules refuse; and `Salsa20Poly1305`, removed, as no other
    library makes it to test against. An 8-byte nonce, or a GCM nonce under
    12 bytes, is too short to pick at random, so `seal` and `open` throw
    `UnsupportedError` there.
  - AES-XTS takes a 32- or 64-byte key whose halves differ, and Blowfish a
    key of 4 to 56 bytes; data under a key they now refuse decrypts only
    with 0.9.x. `Nonce64` and `Nonce128` take exactly 8 and 16 bytes,
    where they padded or cut other lengths, so two values could make the
    same nonce; `Nonce(data, size)` still pads.
  - A one-shot `decrypt` in a padded mode reads the pad from the last block
    only, as the streams did, and a longer pad throws
    `StateError('Invalid padding')`. 0.9 accepted PKCS#7 and ANSI pads of up
    to 255 bytes, which accepts more forged messages and tells a padding
    oracle more. `Padding.zero` strips at most one block, a custom
    `Padding` that overrides `unpad` adds a `blockSize` parameter, and a
    padded stream decryptor that gets no bytes throws, as `decrypt` does.
  - `encryptString` encodes UTF-8, or the `Charset` passed as `encoding:`,
    where 0.9 cut each UTF-16 code unit to 8 bits; text that 0.9 encrypted
    from Latin-1 decrypts with `encoding: Charset.latin1`.
    `decryptString` takes the ciphertext bytes and returns the text.
  - A wrong size throws an `ArgumentError` that names the parameter and
    its length, such as
    `Invalid argument (key): length must be one of [16, 24, 32] bytes: 20`,
    and a size option out of range a `RangeError`, where 0.9 threw
    `StateError`s.
  - `MLKEM.decaps` checks the hash of the encapsulation key stored in the
    decapsulation key, as FIPS 203 Section 7.3 requires, and throws an
    `ArgumentError` naming `decapsulationKey` if it does not match; 0.9
    used an altered key as it was. `MLKEM.$keygen` and `$encaps` are
    removed: `keygen(seed: [...d, ...z])` gives the same key pair.
  - Removed: the one-shot functions (`xor`, `salsa20`, `xsalsa20`,
    `chacha20`, `xchacha20` and their `poly1305` forms); the `AESIn*Mode`,
    `BlowfishIn*Mode` and `TwofishIn*Mode` classes and their one-direction
    classes; `AESCore`, `BlowfishCore` and `TwofishCore`; the `key`, `iv`,
    `padding` and `counter` fields, `resetIV()` and the random IV or nonce
    of a cipher made without one; `$otk()`, `subkey`, `subnonce`, the
    `internal` constructors and `kPos`; the `stream` extension; and the
    base classes `CipherBase`, `Cipher`, `StreamCipher`, `CipherPair`,
    `StreamCipherPair`, `SaltedCipher`, `AEADCipher`, `AEADStreamCipher`
    and the `AEADResult` classes. A cipher of your own extends
    `Converter<List<int>, List<int>>`.
- ✨ **New**
  - The `AEAD` interface, with `seal`, `open`, `sealString` and
    `openString`, which draw a random nonce for each message and put it in
    front, and `AuthenticationException`, which every failed tag check
    throws.
  - `sealer(aad:)` and `opener(aad:)` on every `AEAD`, for data of any
    size, such as a file: one chunked format for every AEAD, of a random
    salt, then chunks of 64 KiB, each with its own tag, under a key derived
    for the stream. The opener gives out a chunk only once its tag matches,
    and throws `AuthenticationException` if a chunk was changed, moved,
    added or taken away, or the stream ends early. The README describes
    the format. `ChaCha20Poly1305.original` has neither.
  - `encryptor(nonce:, aad:)` and `unverifiedDecryptor(nonce:, aad:)` on
    `AESGCM`, both forms of `ChaCha20Poly1305` and `XChaCha20Poly1305`, for
    a stream with one tag that another program reads or wrote. The
    unverified decryptor gives the message before it checks the tag: use
    its output only after a clean end.
  - **AES-GCM-SIV** (RFC 8452): `AES(key).gcmSiv()`, for a key whose
    nonces might repeat. A repeated nonce reveals only whether two
    messages, with their additional data, are the same. It takes a 16- or
    32-byte key.
  - Each call, and each stream once it ends, zeroes the memory it worked
    in, on failure too: keystream blocks, one-time and per-nonce keys, MAC
    state, the tag made to check a message, the key of each `sealer` and
    `opener` stream, and ML-KEM's secrets. It is best effort, as
    [guides/secrets-and-memory.md](guides/secrets-and-memory.md) explains.
  - A stream ends unfinished when its source fails or is cancelled: its
    state is zeroed, the error goes on, and no last chunk or tag comes out,
    so a stream cut short never passes for whole. A chunk after `close()`
    or after a source error gives
    `StateError('The message was already closed')`.
- ⚡ **Performance** (on the VM, against 0.9 on the same machine)
  - Streams give one output chunk per input chunk, where 0.9 gave one per
    block, and run about as fast as one-shot: about 5x faster for AES ECB,
    CBC, PCBC, IGE and XTS, 3x for ChaCha20, Salsa20 and their AEADs,
    4-5.6x for Blowfish and Twofish CBC, 9x for XOR, and 1.1-1.3x for the
    CTR, CFB and OFB modes.
  - One-shot AES-256: GCM 21-35% faster, CCM 39-71%, CTR 10-16%, CFB and
    OFB up to 26%, and CBC, ECB, IGE, PCBC and XTS 7-11%.
  - A new Blowfish cipher is about 1.8x faster at 1 KiB and 2x at 32
    bytes, and a new Twofish cipher 1.35x and 1.9x; 1 MiB is unchanged. A
    reused `AES`, `Blowfish` or `Twofish` object computes its key schedule
    once.
  - ChaCha20, Salsa20 and their AEADs are 2-14% faster, XSalsa20-Poly1305
    on 32 bytes 42%. ML-KEM key generation and encapsulation are about 10%
    faster, and decapsulation 5% with the new hash check. XOR on 32 bytes
    is 11% slower.
- 🐛 **Fixes**
  - An `ArgumentError` for a key, nonce, seed or ML-KEM input of the wrong
    length held the bytes as its `invalidValue`, so logging the error could
    expose a key. It now holds the length.
  - On dart2wasm, AES CBC, IGE, CCM and XTS, and Blowfish and Twofish CBC,
    gave wrong output for a message holding values outside 0..255, such as
    an `Int8List` or `encryptString` of text beyond Latin-1. Every value is
    now read as its low byte, as on the VM and the web.
  - On the web (dart2js), `Nonce64.int64` and `Nonce128.int64` dropped bits
    32 to 63, so nonces or counters that differ only there were the same: a
    millisecond timestamp repeated every 49.7 days. The Poly1305 AEAD and
    GCM streams also lost the high bits of a length of 4 GiB or more, so
    such a tag did not match other implementations.
  - On the web (dart2js), ChaCha20, XChaCha20, Salsa20, XSalsa20 and their
    Poly1305 AEADs took the length of a message of 4 GiB or more modulo
    2^32. In an optimized build (`-O4`, the default of a Flutter web
    release), of a message of 2^32 + k bytes only about the first k bytes
    were encrypted, and the rest came out as the plaintext. On the web, one
    call or stream chunk now takes at most 4292870144 bytes (2^32 - 2^21),
    and more throws an `ArgumentError` before any output: send larger data
    as a stream of smaller chunks.
- 📝 **Documentation**
  - [guides/migrating-to-0.10.md](guides/migrating-to-0.10.md) maps every
    0.9 call to its 0.10 form and says which 0.9 data still decrypts. 16
    more guides go from getting started to contributing, and each of the
    four API categories has its guide as its page.
  - The README and examples recommend XChaCha20-Poly1305 to start with.
    The security notes cover what a repeated nonce gives away, that no AEAD
    commits to its key, short GCM nonces and CCM tags, the block modes'
    missing tag, keys in memory, and when a decrypted stream is whole.
    pub.dev shows the showcase output and the benchmarks as screenshots.
  - SECURITY.md lists the supported versions: security fixes go to the
    latest minor line only, so 0.9.x and older get none.
- 📦 **Dependencies**
  - Bump `hashlib` to `^4.2.3`, which needs convertlib `^4.4.2`. Its
    re-exports (`hashlib.dart`, `codecs.dart`, `random.dart`) carry its
    breaking changes: a `String` without an encoding is hashed as UTF-8,
    every `encoding` takes a convertlib `Charset` instead of a
    `dart:convert` `Encoding`, Poly1305 takes only a 32-byte key, the
    non-cryptographic hashes lose `.hmac`, `.pbkdf2` and `.hkdf`, `pbkdf2`
    and `scrypt` require their work factor, `PBKDF2` and `HKDF` refuse
    `poly1305`, MAC instances keep their own copy of the key, and a bad
    encoded Argon2 or bcrypt hash throws a `FormatException`. The hashlib
    4.1.0, 4.2.0 and 4.2.3 changelogs list the rest.

# 0.9.0

Requires Dart 3.0, on hashlib 4.0.0; the cipher classes are now `final`.

- 💥 **Breaking Changes**
  - Requires Dart 3.0.
  - The cipher, mode and AEAD classes (`AES`, `Blowfish`, `Twofish`,
    every `*In*Mode*` class, `ChaCha20`, `XChaCha20`, `Salsa20`,
    `XSalsa20`, `XOR`, the `*Poly1305` AEADs, `MLKEM`), the
    `AEADResult*` and `AEADStreamResult*` classes, and `Nonce`,
    `Nonce64`, `Nonce128` are now `final`: they can no longer be
    extended or implemented outside the package. To build your own
    cipher, mode or KEM, extend the open bases: `Cipher`,
    `StreamCipher`, `CipherPair`, `StreamCipherPair` (with
    `SaltedCipher`), `AEADCipher`, `AEADStreamCipher`, `KEMBase`,
    `Padding`.
- 📦 **Dependencies**
  - Bump `hashlib` to `^4.0.0`. Its re-exports (`hashlib.dart`,
    `codecs.dart`, `random.dart`) carry its breaking changes: its
    algorithm classes are `final`, and `HashRegistry`,
    `BlockHashRegistry` and `HashBase.stringStraem` (use
    `stringStream`) are removed.

# 0.8.0

Security fixes in the Poly1305 AEADs and AES-GCM, faster ciphers on the VM, on hashlib 3.0.0.

- 💥 **Breaking Changes**
  - **Salsa20-Poly1305** and **XSalsa20-Poly1305** produce a different
    ciphertext and tag, because the message keystream no longer overlaps the
    Poly1305 one-time key (see Fixes). The bare `Salsa20` and `XSalsa20`
    stream ciphers are unaffected. Data sealed with an earlier version must
    be re-sealed.
  - **ChaCha20-Poly1305** and **XChaCha20-Poly1305** produce a different
    ciphertext and tag when the counter is explicitly zero (see Fixes). The
    default counter (1) and the bare stream ciphers are unaffected.
  - `AESInOFBMode` now defaults `sbyte` to 16, as `AES.ofb` and its
    documentation always did, so it gives the same ciphertext as `AES.ofb`.
    To keep the old output: `AESInOFBMode(key, iv: iv)` ->
    `AESInOFBMode(key, iv: iv, sbyte: 8)`.
  - The AES (ECB, CBC, PCBC, IGE, CTR, XTS, GCM), Blowfish and Twofish modes
    read each value of a `List<int>` message as its low byte, as the stream
    ciphers already did. Values outside `0..255` used to spill into the
    neighboring bytes, so such messages now give a different output (and
    GCM tag).
  - `package:cipherlib/hashlib.dart`, `codecs.dart` and `random.dart`
    re-export hashlib 3.0.0 and carry its breaking changes: for example,
    `HashDigest.bigInt()` now defaults to big-endian, and seeded
    `HashlibRandom` sequences change. See the hashlib 3.0.0 changelog.
- ⚡ **Performance** (on the VM)
  - **AES-GCM**: about 3x faster from 1 KB, 1.7x at 32 bytes.
  - **ChaCha20**, **XChaCha20**, **Salsa20**, **XSalsa20** and their
    Poly1305 AEADs: ChaCha20 about 2.3x faster, Salsa20 1.85x, the AEADs
    1.8x.
  - **XOR**: about 7x faster.
  - **AES** ECB, CBC, PCBC, IGE and CTR 1.2-1.3x faster, XTS 1.3x;
    **Blowfish** 1.25x; **Twofish** 1.3x.
- 🐛 **Fixes**
  - **Salsa20-Poly1305** and **XSalsa20-Poly1305** encrypted the message with
    the same keystream block whose first 32 bytes are the Poly1305 one-time
    key, so the key was reused as the message keystream. They now follow the
    libsodium `crypto_secretbox` layout, where the message keystream starts
    at byte 32 of block 0. XSalsa20-Poly1305 ciphertexts now match libsodium's
    `secretbox_easy` test vector.
  - **ChaCha20-Poly1305** and **XChaCha20-Poly1305** with an explicit zero
    counter encrypted the message over block 0, the block that holds the
    Poly1305 one-time key. A zero counter is now bumped to block 1.
  - **AES-GCM** threw a `RangeError` for an IV of 17 to 19, 33 to 35, 49 to 51
    or 65 to 67 bytes — any length one to three bytes past a whole 16-byte
    block. Every other IV length was already correct and is unchanged.
  - The **AES-CBC**, **AES-PCBC**, **AES-CTR**, **AES-CFB** and **AES-OFB**
    constructors accepted a key of any length: a key of 17 to 19, 25 to 27 or
    33 to 35 bytes was silently truncated to its first 16, 24 or 32 bytes, and
    other lengths failed later with an unrelated `StateError`. They now reject
    a key that is not 16, 24 or 32 bytes at construction, as the other AES
    modes already did.
  - **AES-CTR** and **AES-CFB** kept the caller's `Uint8List` key and IV
    instead of copying them, so a key that was a view into a larger buffer
    threw `StateError: Key must be 128, 192, or 256 bits long`. They now copy
    like every other mode.
  - `AESInOFBMode` did not check `sbyte`, so a value outside 1 to 16 failed
    with a `RangeError` from inside `convert`. It is now rejected at
    construction, as `AESInCFBMode` already did.
- 📦 **Dependencies**
  - Bump `hashlib` to `^3.0.0`.

# 0.7.2

- 🐛 Fix **AES-GCM** producing wrong ciphertext on `dart2wasm` for messages of
  about 1 MiB or larger
  ([#28](https://github.com/bitanon/cipherlib/issues/28)). The block counter is
  stored in a `Uint8List`
  view over another buffer, and dart2wasm skips the modulo-256 truncation when
  such a view is assigned an out-of-range value, so `counter[i]++` let the carry
  bleed into the neighbouring byte. From the first 32-bit carry onward the
  keystream desynchronised, silently breaking interoperability with every other
  platform (and with other AES-GCM implementations). All stored counter bytes
  are now masked explicitly.
- ✅ The `inc32` counter behaviour is now pinned against raw AES-ECB at every
  byte-carry boundary, plus an end-to-end check across the 1 MiB boundary, and
  the `dart2wasm` suite runs on every push instead of only at release time.
- ✅ New cross-cutting `test/counter_boundary_test.dart` asserts counter
  continuity — block `j` of a run started at counter `C` equals block `0` of a
  run started at `C + j` — for AES/Twofish/Blowfish CTR, ChaCha20 (32- and
  64-bit counters), XChaCha20, Salsa20 and XSalsa20. Because the starting
  counter is an input, this reaches the 32- and 64-bit carries that no
  achievable message length could walk to, alongside a 1 MiB run per cipher.
- Improve the benchmark harness (`benchmark/_base.dart`): it now reports the
  median per-iteration time sampled across ~25ms batches instead of the
  arithmetic mean, making results robust against GC pauses and keeping each
  batch well above the coarsened web timer resolution. Benchmark tooling only;
  no library code or output is affected.

# 0.7.1

- Bump `hashlib` to `^2.4.2`.

# 0.7.0

- 🔑 Added **ML-KEM** (NIST FIPS 203) post-quantum cryptography with `MLKEM.kem512()`, `MLKEM.kem768()`, and `MLKEM.kem1024()`, supporting key generation, encapsulation, and decapsulation, with deterministic key generation from a 64-byte seed.
- 🧩 Added `KEMBase`, `KEMKeyPair`, and `KEMSecret` core types for key encapsulation mechanisms.

# 0.6.0

- 🐡 Added **Blowfish** block cipher with `ECB`, `CBC`, and `CTR` modes, supporting variable key sizes from 1 to 56 bytes.
- 🐟 Added **Twofish** block cipher with `ECB`, `CBC`, and `CTR` modes, supporting 128, 192, and 256-bit keys.

# 0.5.0

- 🔐 Added **AES-CCM** (Counter with CBC-MAC, RFC-3610) support with `AES(key).ccm(nonce)`, accepting a 7 to 13 byte nonce, additional authenticated data, and a configurable tag size.
- 🔤 Renamed AEAD extensions to fix a spelling error: `ChaCha20ExtentionForPoly1305`, `XChaCha20ExtentionForPoly1305`, `Salsa20ExtentionForPoly1305`, and `XSalsa20ExtentionForPoly1305` are now `...ExtensionForPoly1305` (breaking change).
- 📝 Corrected the README features table by removing unavailable `*Stream` helper functions, and refreshed the embedded usage example.

# 0.4.0

- 🌊 Restored and redesigned stream processing support by refactoring cipher architecture around `StreamCipher`, `AEADStreamCipher`, and `CipherPair`.
- 🔐 Refactored AES modes, ChaCha20, Salsa20, XOR, and AEAD implementations to align behavior across one-shot and stream APIs.
- 🛠️ Updated nonce and typed-data internals plus AES cache generation logic for better correctness and maintainability.
- ✅ Expanded and updated test coverage across AES modes, stream ciphers, AEAD flows, integration parity, and core cipher behaviors.

# 0.3.0

- Removed Stream support (It will be available again in later versions).
- 🛡️ Strengthened input validation for **AES-CBC** by requiring IV length to be exactly 16 bytes.
- 🔒 Improved AEAD verification behavior in **XChaCha20Poly1305** and **XSalsa20Poly1305** by throwing `StateError` on authentication failure.
- ⚙️ Applied security hardening and reliability fixes across AES-GCM, ChaCha20/Salsa20 internals, cipher core helpers, and typed-data utilities.
- ✅ Expanded test coverage with additional security and validation tests, including AES-GCM and typed-data cases.
- 🧪 Added broader **ChaCha20** and **Salsa20** test vectors and scenarios.

# 0.2.0

- ⚙️ Refactored AES (all modes), ChaCha20, Salsa20, and AEAD internals for improved clarity and maintainability.
- 🚀 Improved performance across core cipher paths and benchmark implementations.
- ✅ Expanded and reorganized test coverage across AES, stream ciphers, nonce/padding behavior, and cross-library integration tests.
- 📊 Revamped benchmarking infrastructure and documentation, including native/compiled benchmark support and updated benchmark reports.
- 🛠️ Updated CI/release workflows, refreshed docs/examples, and bumped `hashlib` dependency.

# 0.1.0

- **AES** in ECB, CBC, CTR, CFB, OFB, GCM, XTS, IGE, and PCBC modes.
- **ChaCha20** and **XChaCha20** stream ciphers with **Poly1305** AEAD (`ChaCha20Poly1305`, `XChaCha20Poly1305`).
- **Salsa20** and **XSalsa20** stream ciphers with **Poly1305** AEAD (`Salsa20Poly1305`, `XSalsa20Poly1305`).
- **XOR** stream cipher helpers.
