# _next_

Argument errors no longer hold your key or nonce, and weak keys and nonces of
the wrong length are rejected. Bump to hashlib `^4.2.3`.

- 💥 **Breaking Changes**
  - `Nonce64` and `Nonce128` take exactly 8 and 16 bytes. Their unnamed,
    `bytes` and `hex` constructors padded shorter input with zeros and cut
    longer input, so two different values could make the same nonce. They
    now throw an `ArgumentError`, such as
    `Invalid argument (data): length must be 8 bytes: 9`. Pad short input
    yourself: `Nonce64.hex('0102')` -> `Nonce64.hex('0102000000000000')`.
    `Nonce(data, size)` still pads.
  - AES-XTS takes only a 32- or 64-byte key (AES-128 or AES-256, the sizes
    IEEE 1619 defines), and the key's two halves must differ: XTS needs a
    separate key for its tweak. A 48-byte key throws
    `Invalid argument (key): length must be one of [32, 64] bytes: 48`, and
    a key with equal halves, such as all zeros, throws
    `Invalid argument(s) (key): The two halves of the key must differ`,
    both `ArgumentError`s. Data encrypted under such a key decrypts only
    with 0.9.x; re-encrypt it under a new key.
  - Blowfish keys must be 4 to 56 bytes (32 to 448 bits, as the
    specification defines). A key of 1 to 3 bytes now throws, and any bad
    length throws an `ArgumentError` naming its length, such as
    `Invalid argument (key): length must be 4 to 56 bytes: 3`, where 0.9
    threw `StateError('Key must be between 1 and 56 bytes')`. Data
    encrypted under a shorter key decrypts only with 0.9.x.
  - `AES(key)`, `Blowfish(key)` and `Twofish(key)` check the key and
    compute its key schedule once, and every mode made from one shares
    that schedule. The padding moves to the mode, and the IV to each call:
    `AES(key, padding).cbc(iv).encrypt(message)` ->
    `AES(key).cbc(padding: padding).encrypt(message, iv: iv)`, the same for
    every ECB, CBC, PCBC and IGE mode (`ecb()` takes no IV). AES, Blowfish
    and Twofish `ctr(iv, counterBits)` -> `ctr(counterBits: counterBits)`,
    and AES `cfb(iv, sbyte)` and `ofb(iv, sbyte)` -> `cfb(sbyte: sbyte)` and
    `ofb(sbyte: sbyte)`; `cfb8()`, `cfb64()`, `cfb128()`, `ofb8()`,
    `ofb64()` and `ofb128()` take no IV either. The modes are `AESECB`,
    `AESCBC`, `AESPCBC`, `AESIGE`, `AESCTR`, `AESCFB`, `AESOFB`,
    `BlowfishECB`, `BlowfishCBC`, `BlowfishCTR`, `TwofishECB`, `TwofishCBC`
    and `TwofishCTR`, with private constructors. `encryptor()` and
    `decryptor()` return a `Converter<List<int>, List<int>>`:
    `mode.encryptor.bind(stream)` ->
    `stream.transform(mode.encryptor(iv: iv))`. Every converter's lists
    are `Uint8List`s, and its stream pipes straight into an `IOSink`:
    `stream.transform(mode.encryptor(iv: iv)).pipe(file.openWrite())`.
    An encryptor with an IV encrypts one message, and a second use throws
    `StateError('The IV of this encryptor was already used')`. `dispose()`
    zeroes the key and its schedule, and any later call throws
    `StateError('The cipher is disposed')`.
  - AES-XTS moves to `AES.xts(key)`, with the tweak or the sector number
    in each call: `AES(key).xts(tweak).encrypt(unit)` ->
    `AES.xts(key).encrypt(unit, tweak: tweak)`, and
    `AESInXTSMode.fromSector(key, Nonce64.int64(n)).encrypt(unit)` ->
    `AES.xts(key).encrypt(unit, sector: n)`. `AES(key)` takes only 16, 24
    or 32 bytes, so it no longer takes a 64-byte XTS key. Passing both a
    tweak and a sector, or neither, throws
    `Invalid argument(s): Pass either a tweak or a sector`. The mode is
    `AESXTS`; its `encryptor()` and `decryptor()` converters can be reused,
    each conversion one data unit, and `dispose()` zeroes both keys.
  - AES-XTS refuses a data unit longer than 2^20 blocks (16 MiB), the
    most IEEE 1619 allows, with
    `Invalid argument (message): longer than 2^20 blocks: 16777217`; a
    stream refuses the chunk that crosses it, before any of its output.
    0.9 encrypted any length.
  - A wrong size throws an `ArgumentError` naming the parameter, where 0.9
    threw a `StateError`: an AES or Twofish key of the wrong length
    `Invalid argument (key): length must be one of [16, 24, 32] bytes: 20`,
    from `AES(key)` for every AES mode, GCM and CCM included; an IV of the
    wrong length `Invalid argument (iv): length must be 8 bytes: 7` (16
    bytes for AES and Twofish, 16 or 32 for AES IGE); an XTS tweak that is
    not 16 bytes; a `counterBits` outside 1 to 64 (1 to 128 for AES and
    Twofish)
    `RangeError (counterBits): Invalid value: Not in inclusive range 1..64: 0`;
    and an AES CFB or OFB `sbyte` outside 1 to 16
    `RangeError (sbyte): Invalid value: Not in inclusive range 1..16: 17`.
  - AES, Blowfish and Twofish CTR refuse a message longer than 2^`counterBits`
    blocks, the point where the keystream would repeat, with
    `Invalid argument (message): longer than 2^13 blocks of the counter: 65537`;
    a stream refuses the chunk that crosses it, before any of its output.
    0.9 wrapped the counter and reused the keystream.
  - AES ECB, CBC, PCBC, IGE, CTR, CFB, OFB and XTS, Blowfish and Twofish
    `encryptString` encode the text as UTF-8, or the `Charset` you pass as
    `encoding:`, where 0.9 cut each UTF-16 code unit to 8 bits.
    `decryptString` takes the ciphertext bytes and returns the text. Text
    that 0.9 encrypted from Latin-1 characters decrypts with
    `encoding: Charset.latin1`.
  - Removed from AES, Blowfish and Twofish: the `noPadding`, `byte`,
    `ansi` and `pkcs7` constructors (pass `padding:` to the mode), the
    `key` and `padding` fields, the random IV of a mode made without one,
    `iv` and `resetIV()`, the mode classes `AESInECBMode`, `AESInCBCMode`,
    `AESInPCBCMode`, `AESInIGEMode`, `AESInCTRMode`, `AESInCFBMode`,
    `AESInOFBMode` and `AESInXTSMode`, the one-direction classes
    (`AESInCBCModeEncrypt`, `AESInCTRModeCipher`, `AESInCFBModeCipher`,
    `BlowfishInECBModeEncrypt`, `TwofishInECBModeEncrypt` and the others),
    `AESCore`, `BlowfishCore` and `TwofishCore`.
    `AESInCTRMode.iv(key, nonce: nonce, counter: counter)` and
    `TwofishInCTRMode.iv(...)` -> `AES(key).ctr()` and `Twofish(key).ctr()`
    with `iv: [...nonce.reverse().bytes, ...counter.reverse().bytes]`.
  - A padded AES, Blowfish or Twofish stream decryptor that gets no bytes
    at all throws `StateError('Invalid padding')`, as a one-shot `decrypt`
    of no bytes does; 0.9's stream gave an empty message.
  - A one-shot `decrypt` in AES ECB, CBC, PCBC and IGE, and in Blowfish
    and Twofish ECB and CBC, reads the pad from the last block only, as
    the stream decryptors already did. It accepted a PKCS#7 or ANSI pad of
    up to 255 bytes and a byte pad that began before the last block, which
    accepts more forged messages and tells a padding oracle more. Such a
    pad now throws `StateError('Invalid padding')`. A custom `Padding` gets
    only the last block in `getPadLength`, and a length it returns beyond
    that block throws the same error. PKCS#7, ANSI and byte
    padding made by cipherlib decrypt as before. `Padding.zero` strips at
    most one block, so a message that ends in zeros keeps those before the
    last block, where 0.9 stripped them too.
  - `Padding.unpad` takes an optional `blockSize`, and with it reads the
    pad from the last block only. A custom `Padding` that overrides `unpad`
    adds the parameter: `unpad(block, [size])` ->
    `unpad(block, [size, blockSize])`. A `blockSize` below 1 throws a
    `RangeError`.
  - `Padding.pad`, `getPadLength` and `unpad` throw a `RangeError` (an
    `ArgumentError`) for a `size` outside the block, such as
    `RangeError (size): Invalid value: Not in inclusive range 0..16: 17`,
    where 0.9 threw `StateError('Invalid block size')`.
  - `MLKEM.decaps` checks the hash of the encapsulation key stored in the
    decapsulation key, as FIPS 203 Section 7.3 requires, and throws
    `Invalid argument(s) (decapsulationKey): hash check failed` when it
    does not match. 0.9 used a corrupted or altered key as it was.
  - `MLKEM.$keygen(d, z)` and `MLKEM.$encaps(ek, m)` are removed.
    `keygen(seed: [...d, ...z])` gives the same key pair. `encaps` draws
    `m` from a secure random generator, as FIPS 203 requires, so
    encapsulation with a chosen `m` is no longer public.
  - `XOR` is a keyed object with `encrypt` and `decrypt`:
    `XOR(key).convert(message)` and `xor(message, key)` ->
    `XOR(key).encrypt(message)`. For streams, `encryptor()` and
    `decryptor()` return a `Converter<List<int>, List<int>>`:
    `XOR(key).bind(stream)` -> `stream.transform(XOR(key).encryptor())`.
    `dispose()` zeroes the cipher's copy of the key, and any later call
    throws `StateError('The cipher is disposed')`. Removed: the `xor` function,
    the `key` field, and the `kPos` argument of `convert`, which counted
    32-bit words for a long message and bytes for a short one. `XOR` is no
    longer a `StreamCipher`, so it has no `stream` extension.
  - `Salsa20` and `XSalsa20` are keyed objects that take the nonce, and the
    block to start from as `counter`, in each call:
    `Salsa20(key, nonce, counter).convert(message)` and
    `salsa20(message, key, nonce: nonce, counter: counter)` ->
    `Salsa20(key).encrypt(message, nonce: nonce, counter: n)`, the same for
    `XSalsa20`. The counter is an `int`, where 0.9 took a `Nonce64`, and
    still starts at 0; a 16-byte Salsa20 nonce and a 32-byte XSalsa20 nonce
    still hold it. Every key size and nonce length of 0.9 gives the same
    output. For streams, `encryptor()` and `decryptor()` return a
    `Converter<List<int>, List<int>>`: `Salsa20(key, nonce).bind(stream)` ->
    `stream.transform(Salsa20(key).encryptor(nonce: nonce))`. An encryptor
    encrypts one message, and a second use throws
    `StateError('The nonce of this encryptor was already used')`.
    `dispose()` zeroes the key, and any later call throws
    `StateError('The cipher is disposed')`. Removed: the `salsa20` and
    `xsalsa20` functions, the random nonce of a cipher made without one,
    `iv`, `resetIV()`, the `key` and `counter` fields, `$otk()`, the `otk`
    argument of `convert` and `bind`, `XSalsa20.internal`, `subkey` and
    `subnonce`, and the `stream` extension.
  - `XSalsa20` reports a bad key, nonce or counter as the other ciphers
    do: `Invalid argument (key): length must be one of [16, 32] bytes: 20`,
    `Invalid argument (nonce): length must be one of [24, 32] bytes: 16`
    and `Invalid argument(s) (counter): not expected with a 32-byte nonce`,
    where 0.9 threw `ArgumentError('The key should be either 16 or 32 bytes')`,
    `ArgumentError('The nonce should be either 24 or 32 bytes')` and
    `ArgumentError('Counter is not expected with 32-byte nonce')`.
  - `Salsa20` and `XSalsa20` refuse a message that needs more blocks than
    the 64-bit counter has left, with
    `Invalid argument (message): needs more blocks than the 64-bit counter has left: 257`;
    a stream refuses the chunk that crosses it, before any of its output.
    0.9 wrapped the counter to 0 and reused the keystream. A negative
    `counter` throws
    `RangeError (counter): Invalid value: Not greater than or equal to 0: -1`.
  - `XSalsa20Poly1305` is NaCl's `crypto_secretbox`, byte for byte, and a
    keyed object that implements the new `AEAD` interface:
    `XSalsa20(key, nonce).poly1305().sign(message)` and
    `xsalsa20poly1305(message, key, nonce: nonce)` ->
    `XSalsa20Poly1305(key).encrypt(message, nonce: nonce)`, which returns
    the tag, then the ciphertext, as `crypto_secretbox_easy` does, or
    `encryptDetached` for the two apart. `decrypt(cipherText, nonce: nonce)`
    checks the tag before it returns any byte, and takes a detached tag as
    `tag:`. 0.9 computed the tag differently from libsodium, so its data
    does not decrypt in 0.10. The cipher takes only a 32-byte key and a
    24-byte nonce, with no counter and no additional data: a 16-byte key
    throws `Invalid argument (key): length must be 32 bytes: 16`, and an
    `aad` that is not empty throws
    `Invalid argument(s) (aad): XSalsa20Poly1305 takes no additional data`.
    A tag that does not match, or a ciphertext shorter than a tag, throws
    `AuthenticationException`, where 0.9 threw
    `StateError('Message authenticity check failed')`. `dispose()` zeroes
    the key. Removed: the `poly1305()` extension on `XSalsa20`, the
    `xsalsa20poly1305` function, `sign`, `verify`, `signStream`,
    `verifyStream`, `convert`, `bind`, `iv` and `resetIV()`.
  - `Salsa20Poly1305`, the `poly1305()` extension on `Salsa20` and the
    `salsa20poly1305` function are removed: no other library makes this
    construction, so no outside test can check it. Use `XSalsa20Poly1305`
    or `XChaCha20Poly1305`. Its data decrypts only with 0.9.x.
  - `ChaCha20` and `XChaCha20` are keyed objects that take the nonce, and
    the block to start from as `counter`, in each call:
    `ChaCha20(key, nonce, counter).convert(message)` and
    `chacha20(message, key, nonce: nonce, counter: counter)` ->
    `ChaCha20(key).encrypt(message, nonce: nonce, counter: n)`, the same for
    `XChaCha20`. The counter is an `int`, where 0.9 took a `Nonce64`, and
    it starts at 0, as in libsodium and Go. 0.9 started at 1 when you gave
    no counter, so pass `counter: 1` to decrypt that data. A 16-byte
    ChaCha20 nonce and a 32-byte XChaCha20 nonce still hold the counter.
    Every key size and nonce length of 0.9 gives the same output from the
    same counter. For streams, `encryptor()` and `decryptor()` return a
    `Converter<List<int>, List<int>>`: `ChaCha20(key, nonce).bind(stream)`
    -> `stream.transform(ChaCha20(key).encryptor(nonce: nonce, counter: 1))`.
    An encryptor encrypts one message, and a second use throws
    `StateError('The nonce of this encryptor was already used')`.
    `dispose()` zeroes the key, and any later call throws
    `StateError('The cipher is disposed')`. Removed: the `chacha20` and
    `xchacha20` functions, the random nonce of a cipher made without one,
    `iv`, `resetIV()`, the `key`, `counter`, `counterBytes` and
    `avoidBlockZero` fields, `hasZeroCounter`, `$otk()`, `$aead()`,
    `XChaCha20.internal`, `subkey` and `subnonce`, and the `stream`
    extension.
  - `XChaCha20` reports a bad key, nonce or counter as the other ciphers
    do: `Invalid argument (key): length must be one of [16, 32] bytes: 20`,
    `Invalid argument (nonce): length must be one of [24, 28, 32] bytes: 16`
    and `Invalid argument(s) (counter): not expected with a 32-byte nonce`,
    where 0.9 threw `ArgumentError('The key should be either 16 or 32 bytes')`,
    `ArgumentError('The nonce should be either 24, 28 or 32 bytes')` and
    `ArgumentError('Counter is not expected with 32-byte nonce')`.
  - `ChaCha20` and `XChaCha20` refuse a message that needs more blocks than
    the counter has left: 32 bits with a 12-byte ChaCha20 or 28-byte
    XChaCha20 nonce, 64 bits with the others. It throws
    `Invalid argument (message): needs more blocks than the 32-bit counter has left: 257`,
    and a stream refuses the chunk that crosses it, before any of its
    output. 0.9 wrapped the counter to 0 and reused the keystream. A
    `counter` past 32 bits with a 12- or 28-byte nonce throws
    `RangeError (counter): Invalid value: Not in inclusive range 0..4294967295: 4294967296`,
    where 0.9 kept its low 32 bits, and a negative one throws a
    `RangeError`.
  - `ChaCha20Poly1305` and `XChaCha20Poly1305` are keyed objects that
    implement the `AEAD` interface: `ChaCha20(key, nonce).poly1305()` and
    `chacha20poly1305(message, key, nonce: nonce, aad: aad)` ->
    `ChaCha20Poly1305(key).encrypt(message, nonce: nonce, aad: aad)`, which
    returns the ciphertext, then the tag, or `encryptDetached` for the two
    apart; the same for `XChaCha20Poly1305`.
    `decrypt(cipherText, nonce: nonce, aad: aad)` checks the tag before it
    returns any byte, and takes a detached tag as `tag:`. They take only a
    32-byte key and the standard nonce, 12 bytes for `ChaCha20Poly1305` and
    24 for `XChaCha20Poly1305`, with no counter: a 16-byte key throws
    `Invalid argument (key): length must be 32 bytes: 16`. 0.9 data made
    with a 16-byte key, a counter or another nonce length decrypts only
    with 0.9.x. A message longer than 2^38 - 64 bytes throws
    `Invalid argument (message): longer than 274877906880 bytes: 274877906881`:
    past it, 0.9 wrapped the 32-bit block counter of a 12-byte ChaCha20 or
    28-byte XChaCha20 nonce to block 0, which holds the Poly1305 key, so
    the key could be read from the output and tags forged. A tag that does
    not match, or a ciphertext shorter than a tag, throws
    `AuthenticationException`, where 0.9 threw
    `StateError('Message authenticity check failed')`. `dispose()` zeroes
    the key. Removed: the `poly1305()` extensions on `ChaCha20` and
    `XChaCha20`, the `chacha20poly1305` and `xchacha20poly1305` functions,
    `sign`, `verify`, `signStream`, `verifyStream`, `convert`, `bind`, `iv`
    and `resetIV()`.
  - `ChaCha20Poly1305.original(key)` takes the place of
    `ChaCha20(key, nonce).poly1305()` with an 8-byte nonce, and is
    libsodium's original construction
    (`crypto_aead_chacha20poly1305_encrypt`): the tag covers the additional
    data and the ciphertext, each followed by its length, with no padding.
    0.9 padded them as the IETF form does, so its data does not decrypt in
    0.10. An 8-byte nonce is too short to pick at random, so `seal`,
    `open`, `sealString` and `openString` throw
    `UnsupportedError('A nonce of 8 bytes is too short to pick at random: pass a nonce to encrypt and decrypt')`.
  - `AEADCipher`, `AEADStreamCipher`, `AEADResult`, `AEADResultWithIV`,
    `AEADStreamResult` and `AEADStreamResultWithIV` are removed. The
    authenticated ciphers implement `AEAD`, and `encryptDetached` returns
    the record `(:cipherText, :tag)`: `result.data` -> `result.cipherText`
    and `result.mac.bytes` -> `result.tag`.
  - AES-GCM and AES-CCM implement the `AEAD` interface, with the nonce
    and the additional data in each call, and the sizes set on the object:
    `AES(key).gcm(iv, aad: aad, tagSize: t).encrypt(message)` ->
    `AES(key).gcm(nonceSize: iv.length, tagSize: t).encrypt(message, nonce: iv, aad: aad)`,
    the same for `ccm`. Both take a 12-byte nonce and a 16-byte tag by
    default, and `seal` and `open` pick the nonce at random. A CCM made
    without a nonce drew 13 random bytes in 0.9, which caps a message at
    65,535 bytes; it now draws 12. `encryptString` and `decryptString` ->
    `sealString` and `openString`. The modes are `AESGCM` and `AESCCM`, with
    private constructors, and share the key schedule of their `AES`
    object, whose `dispose()` stops them too; the GHASH table of the key
    is built once, by the first `gcm()`. With a nonce under 12 bytes,
    `seal`, `open`, `sealString` and `openString` throw
    `UnsupportedError('A nonce of 8 bytes is too short to pick at random: pass a nonce to encrypt and decrypt')`.
  - AES-GCM follows Go's rules. The tag is 12 to 16 bytes, where 0.9 took
    1 to 16: a shorter one throws
    `RangeError (tagSize): Invalid value: Not in inclusive range 12..16: 8`,
    where 0.9 threw `StateError('Tag size must be between 1 and 16')`. The
    nonce is at least 1 byte, where 0.9 took an empty one:
    `RangeError (nonceSize): Invalid value: Not greater than or equal to 1: 0`.
    A message longer than 2^36 - 32 bytes throws
    `Invalid argument (message): longer than 68719476704 bytes: 68719476705`:
    past it, the 32-bit block counter comes back to the block that masks
    the tag. Data made with a tag under 12 bytes or an empty nonce
    decrypts only with 0.9.x.
  - AES-CCM reports a bad size with an error that names it: a nonce
    outside 7 to 13 bytes
    `RangeError (nonceSize): Invalid value: Not in inclusive range 7..13: 14`,
    a tag that is not 4, 6, 8, 10, 12, 14 or 16 bytes
    `Invalid argument (tagSize): must be 4, 6, 8, 10, 12, 14 or 16: 5`, a
    message too long for the length field the nonce leaves
    `Invalid argument (message): longer than 65535 bytes: 65536`, and
    additional data of 2^32 bytes or more
    `Invalid argument (aad): longer than 4294967295 bytes: 4294967296`,
    where 0.9 threw the `StateError`s `'Nonce must be between 7 and 13 bytes'`,
    `'Tag size must be an even number between 4 and 16'`,
    `'Message is too large for nonce size'` and
    `'Additional authenticated data is too large'`.
  - AES-GCM and AES-CCM throw `AuthenticationException` for a tag that
    does not match and for a ciphertext shorter than a tag, where 0.9
    threw `StateError('Message authentication check failed')` and
    `StateError('Invalid message size')`. Each byte of a tag is read as its
    low 8 bits, as every other input is; 0.9 compared GCM's as given.
  - AES-GCM streams: `gcm.encryptor.bind(stream)` ->
    `stream.transform(gcm.encryptor(nonce: iv, aad: aad))`, which encrypts
    one message, and `gcm.decryptor.bind(stream)` ->
    `stream.transform(gcm.unverifiedDecryptor(nonce: iv, aad: aad))`, which
    gives the message before it checks the tag, as 0.9's did. AES-CCM has
    no single-tag stream any more, as its MAC needs the length of the
    message before it starts: decrypt in memory, or use the new `sealer`
    and `opener` for data too large for it. Removed: `AESInGCMMode`,
    `AESInCCMMode`, `AESInGCMModeEncrypt`, `AESInGCMModeDecrypt`,
    `AESInCCMModeEncrypt`, `AESInCCMModeDecrypt`,
    `AESInGCMModeCipherCore` and `AESInCCMModeCipherCore`, with their
    `key`, `aad`, `iv` and `resetIV()`, and the random nonce of a mode made
    without one.
  - The 0.9 base classes are removed, as no cipher uses them any more:
    `CipherBase`, `Cipher`, `StreamCipher`, `CipherPair`,
    `StreamCipherPair` and `SaltedCipher`, and with them the `stream`
    extension on single bytes (`StreamCipherExtension`). A cipher of your
    own is a `Converter<List<int>, List<int>>`, as each cipherlib converter
    is: `class MyCipher extends StreamCipher` ->
    `class MyCipher extends Converter<List<int>, List<int>>`, with
    `startChunkedConversion` for streams.
- ✨ **New**
  - The `AEAD` interface, which every authenticated cipher implements:
    `name`, `nonceSize`, `tagSize`, `encrypt`, `encryptDetached`,
    `decrypt`, and `seal`, `open`, `sealString` and `openString`, which
    draw a random nonce for each message and put it in front of the
    result. `sealString` and `openString` encode UTF-8 by default.
  - `AuthenticationException`, which every failed tag check throws.
  - `encryptor(nonce:, aad:)` and `unverifiedDecryptor(nonce:, aad:)` on
    both forms of `ChaCha20Poly1305`, on `XChaCha20Poly1305` and on
    `AESGCM`, for data
    too large for memory that another program reads or wrote with one tag.
    The encryptor gives each chunk's ciphertext as it comes and the tag at
    the end, as 0.9's `signStream` did. The unverified decryptor gives the
    message before it checks the tag, and throws `AuthenticationException`
    when the stream ends if the tag does not match: use its output only
    after a clean end.
  - `sealer(aad:)` and `opener(aad:)` on every `AEAD`, for data too large
    for memory, such as a file: a chunked format, the same for every AEAD,
    of a random 16-byte salt, then chunks of 64 KiB, each with its own
    16-byte tag, under a key derived for the stream with HKDF-SHA256. The
    opener gives out a chunk only once its tag matches, holds at most one
    chunk in memory, and throws `AuthenticationException` if a chunk was
    changed, moved, added or taken away, or the stream ends early. A
    stream holds at most 2^48 bytes, and more throws
    `Invalid argument (message): longer than 281474976710656 bytes: 281474976710657`.
    `ChaCha20Poly1305.original` throws `UnsupportedError` from both. The
    README describes the format.
  - **AES-GCM-SIV** (RFC 8452): `AES(key).gcmSiv()` gives an `AESGCMSIV`,
    an `AEAD` with a 12-byte nonce and a 16-byte tag, for a key whose
    nonces might repeat. A repeated nonce reveals only whether two
    messages, with their additional data, are the same. It takes a 16- or
    32-byte key, and throws `UnsupportedError` for a 24-byte one, which
    the RFC does not define. It reads a message twice, so it works in
    memory, or through `sealer` and `opener`, and has no `encryptor`.
  - Each call, and each stream once its message ends, zeroes the memory
    it worked in, when it fails too: keystream blocks, Poly1305 one-time
    keys, MAC and GHASH state, the tag made to check a message, the keys
    XChaCha20, XSalsa20 and AES-GCM-SIV derive for each nonce, the masks of
    AES-XTS, the key of each `sealer` and `opener` stream, and ML-KEM's
    seeds, messages, keys and secret polynomials and its copy of the
    decapsulation key. A raw ChaCha20 or Salsa20 call checks its counter
    before it copies the key. The converters of the raw stream ciphers no
    longer keep a copy of the key. Zeroing is best effort: the garbage
    collector may leave copies it made, and the padded block modes leave
    one more copy of the message, as
    [guides/secrets-and-memory.md](guides/secrets-and-memory.md) says. So
    that a stream never runs on zeroed state, a converter's sink throws
    `StateError('The message was already closed')` for a chunk after
    `close()`, and a second `close()` does nothing.
  - `stream.transform(converter)` ends the message unfinished when the
    source fails or the subscription is cancelled, and zeroes its state,
    for every converter but `XOR`'s, which holds no key of its own.
    The error goes on, and no last chunk or tag comes out, so a stream cut
    short never passes for whole, even under a listener that keeps its
    subscription after an error, which is Dart's default. A chunk after a
    source error gives a `StateError('The message was already closed')`
    error, and the output ends with the source. An error at the end of the
    message, such as an `opener` given a stream cut short, goes on, then
    the output ends.
- ⚡ **Performance** (on the VM)
  - **ML-KEM**: key generation and encapsulation about 10% faster,
    decapsulation about 5% faster with the new hash check included.
  - **XOR** streams about 9x faster: each chunk is XORed a word at a time,
    and gives one output chunk.
  - **Blowfish**: a new cipher that encrypts 1 KiB or 32 bytes is about
    1.8-2.1x faster, as the key schedule is computed once instead of twice,
    and a `Blowfish` object reused for many messages computes it only once.
    1 MiB is unchanged. CBC streams are about 5.6x faster and CTR streams
    1.1x: each chunk gives one output chunk, where CBC gave one per 8-byte
    block.
  - **Twofish**, for the same reasons: a new cipher that encrypts 1 KiB is
    about 1.2-1.5x faster and one that encrypts 32 bytes 1.8-2x, and 1 MiB
    is unchanged. CBC streams are about 4x faster and CTR streams 1.1x.
    The block functions now check the state and block once per call, then
    read them without a check: another 4-7% at 1 MiB and up to 7% at
    1 KiB.
  - **AES** ECB, CBC, PCBC, IGE and XTS streams are about 5x faster, as
    fast as one-shot: each chunk gives one output chunk, where 0.9 gave
    one per 16-byte block. One-shot is 2% faster overall: a new cipher
    that encrypts 32 bytes is about 5-12% faster in CBC, IGE and XTS, 1 MiB
    stays within 6% of 0.9, and a reused `AES` object computes its round
    keys only once.
  - **AES** CTR, CFB and OFB: a new cipher that encrypts 32 bytes is about
    1.3-1.7x faster. CFB and OFB are up to 1.25x faster at 1 KiB and 1 MiB,
    and CTR is unchanged there. Their streams are about 1.2-1.3x faster,
    within 5% of one-shot.
  - **AES-GCM** and **AES-CCM** work on 32-bit words, and one-shot GCM
    runs CTR and GHASH in one pass. CCM is about 1.5-1.8x faster at every
    size. GCM is about 1.4x faster at 32 bytes and up to 1.1x at 1 KiB,
    and 1 MiB is unchanged; its streams are as fast as one-shot. The GHASH
    table is built once per `AES` object, by its first `gcm()`.
  - **AES**, on top of the above: every mode is another 5-12% faster at
    every size, AES-GCM about 15-20% and AES-GCM-SIV up to 20%. The block
    functions check their round keys and block once per call, then read
    them without a check at every word, and GHASH and POLYVAL read their
    table the same way.
  - **Salsa20** and **XSalsa20** streams are about 3x faster, as fast as
    one-shot: each chunk gives one output chunk, where 0.9 gave one per
    64-byte block. One-shot is unchanged at 1 MiB and 1 KiB, and 32 bytes
    is about 18% faster for Salsa20 and 24% for XSalsa20Poly1305. The
    keystream checks its range once per call, and it and the rounds then
    read their blocks without a check: another 1-9%.
  - **ChaCha20**, **XChaCha20** and their Poly1305 AEADs: streams are
    about 3x faster, as fast as one-shot: each chunk gives one output
    chunk, where 0.9 gave one per 64-byte block. One-shot is unchanged at
    1 MiB and 1 KiB, and ChaCha20 at 32 bytes is about 17% faster. The
    keystream and rounds read their blocks without a check, as in Salsa20:
    up to another 7%.
- 🐛 **Fixes**
  - An `ArgumentError` for a key, nonce, seed or ML-KEM input of the wrong
    length held the bytes themselves as its `invalidValue`, so logging the
    error could expose a key. It now holds the length, and the text ends
    with it instead of a type name that differed between platforms:
    `Invalid argument (key): length must be one of [16, 32] bytes: 3`. An
    empty `XOR` key reports `0`; a `counter` given with a 16-byte nonce and
    an ML-KEM key that fails the modulus check carry no value.
  - On dart2wasm, AES in CBC, IGE, CCM and XTS mode, and Blowfish and
    Twofish in CBC mode, gave wrong output for a message holding values
    outside 0..255, such as an `Int8List` or `encryptString` of text beyond
    Latin-1: the last, partial block or the CCM tag came out wrong. Every
    value is now read as its low byte, as on the VM and the web.
  - On the web (dart2js), `Nonce64.int64` and `Nonce128.int64` dropped bits
    32 to 63, so 64-bit nonces or counters that differ only there gave the
    same bytes: a repeated nonce in CTR, XTS, ChaCha20 or Salsa20, and a
    millisecond timestamp repeated every 49.7 days. The streams of the
    Poly1305 AEADs and GCM also lost the high bits of a length of 4 GiB or
    more there, so such a tag did not match other implementations. The VM
    and wasm were right.
  - On the web (dart2js), ChaCha20, XChaCha20, Salsa20, XSalsa20 and their
    Poly1305 AEADs took the length of a message of 4 GiB or more modulo
    2^32. In an optimized build (`-O4`, the default of a Flutter web
    release), of a message of 2^32 + k bytes only about the first k bytes
    were encrypted, and the rest came out as the plaintext; other builds
    threw an error. On the web, one call or one stream chunk of any cipher
    or mode now takes at most 4292870144 bytes (2^32 - 2^21), and more
    throws an `ArgumentError` before any output:
    `Invalid argument (message): longer than 4292870144 bytes, the most a call or chunk takes on the web: 4294967296`.
    Send larger data as a stream of smaller chunks. The VM and wasm were
    right.
- 📝 **Documentation**
  - Add [guides/migrating-to-0.10.md](guides/migrating-to-0.10.md), which
    maps every 0.9 call to its 0.10 form and lists which 0.9 data still
    decrypts.
  - New guides in `guides/`, from beginner to contributor: getting
    started, choosing a cipher, authenticated encryption, large data and
    files, block cipher modes, stream ciphers, key encapsulation, nonces
    and limits, secrets in memory, the stream format, performance and
    platforms, architecture, contributing, testing, benchmarking and a
    vocabulary.
  - The API reference groups every symbol in four categories, each with
    its guide as its page: authenticated encryption, block ciphers, stream
    ciphers and key encapsulation.
  - The README shows the output of a new `example/showcase_example.dart`
    and links the guides. pub.dev shows that output and an excerpt of the
    benchmark tables as screenshots.
  - The README and `example/cipherlib_example.dart` recommend
    XChaCha20-Poly1305 to start with, as the guides do: its random 24-byte
    nonces are safe for any practical number of messages under one key.
    AES-256-GCM moves to the recipes, for where AES is required.
  - The README's security notes add what a repeated nonce gives away in
    each cipher, never sharing a key between a raw cipher and its AEAD, the
    block modes' missing tag, keys in memory, and when a decrypted stream
    is whole.
  - The docs warn that no AEAD commits to its key, so one ciphertext can
    open under two keys; that a GCM nonce under 12 bytes is too short to
    pick at random; and that a CCM tag of 4 bytes is guessed once in about
    4 billion tries.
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
