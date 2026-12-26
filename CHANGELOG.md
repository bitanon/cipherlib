# 0.12.0

SLH-DSA post-quantum signatures (FIPS 205), the FrodoKEM post-quantum key
encapsulation, the verification of LMS, HSS, XMSS and XMSS^MT signatures,
ECDH and ECDSA on P-256, P-521, secp256k1 and the Brainpool curves, Schnorr
signatures (BIP 340), RSA keys, signatures and encryption, finite-field
Diffie-Hellman, HPKE public-key encryption, the ECVRF verifiable random
function, and elliptic-curve keys in DER and PEM.

- ✨ **New**
  - **SLH-DSA** (FIPS 205): `SLHDSA.sha2_128s()` to `SLHDSA.shake_256f()`,
    the twelve parameter sets of the stateless hash-based signature NIST
    standardized from SPHINCS+
    ([#27](https://github.com/bitanon/cipherlib/issues/27)), on the
    signature API of ML-DSA. Its security rests on SHA-2 or SHAKE256 alone.
    An `s` set makes the small signatures (7856 bytes at category 1) and an
    `f` set signs ten to twenty times faster. `sign` and `verify` take a
    context of up to 255 bytes; signatures are hedged with fresh random
    bytes, or the same every time with `deterministic: true`; and `keygen`
    takes a seed of `seedSize` bytes: SK.seed, SK.prf and PK.seed. The
    pre-hash form, HashSLH-DSA, is not included. On the VM it runs at about
    5.5x the speed of `pqcrypto` in the SHA-2 sets and 18x in the SHAKE
    sets.
  - **FrodoKEM** (draft-longa-cfrg-frodokem-04, ISO/IEC 18033-2:2006/Amd
    2): `FrodoKEM.aes640()` to `FrodoKEM.shake1344()`
    ([#39](https://github.com/bitanon/cipherlib/issues/39)), the
    post-quantum KEM on plain Learning With Errors, with no ring or module
    structure, on the `KEMBase` API of ML-KEM. Its six sets are the
    security categories 1, 3 and 5, each with its matrix from AES-128 or
    from SHAKE128, and their secrets are 16, 24 and 32 bytes. An
    encapsulation key is 9616 to 21520 bytes. `EFrodoKEM` has the same
    sets without the salt, for a key pair used for one exchange only.
  - **LMS and HSS verification** (RFC 8554, NIST SP 800-208): `LMS()` and
    `HSS()` ([#41](https://github.com/bitanon/cipherlib/issues/41)), the
    stateful hash-based signatures of firmware and software updates.
    `verify(publicKey, message, signature)` reads the parameter sets from
    the key: trees of height 5 to 25, Winternitz widths of 1 to 8 bits, the
    hash functions SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192 of
    RFC 9858, and up to 8 levels in `HSS`. Signing and key generation are
    not included: a private key is a state that must never sign twice.
  - **XMSS and XMSS^MT verification** (RFC 8391, NIST SP 800-208): `XMSS()`
    and `XMSSMT()` ([#41](https://github.com/bitanon/cipherlib/issues/41)),
    the other stateful hash-based signatures of SP 800-208.
    `verify(publicKey, message, signature)` reads the parameter set from
    the key: the 12 sets of XMSS, with a tree of height 10, 16 or 20, and
    the 32 of XMSS^MT, with 2 to 12 layers of trees and a height of 20, 40
    or 60 in all, on SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192.
    A signature whose leaf number is past the last leaf of the tree is
    refused. Signing and key generation are not included.
  - **P-256 and P-521**: `ECDH.p256()` and `ECDH.p521()`, and
    `ECDSA.p256()` with SHA-256 and `ECDSA.p521()` with SHA-512
    ([#42](https://github.com/bitanon/cipherlib/issues/42)), with the
    calls and options of the P-384 forms. Keys are 32 and 66 bytes, and a
    DER signature on P-521 takes the two-byte length form. On the VM they
    run at 10 to 49 times the speed of `pointycastle`.
  - **secp256k1** (SEC 2): `ECDH.secp256k1()` and `ECDSA.secp256k1()`
    with SHA-256, on the curve of Bitcoin and Ethereum
    ([#46](https://github.com/bitanon/cipherlib/issues/46)), with the
    calls, options and key encodings of the NIST curves. `sign` returns the
    signature with the lower s (BIP 146, EIP-2), and `lowS: true` makes
    `verify` refuse the other. On the VM, signing runs at about 40 times
    and verifying at 22 times the speed of `pointycastle`.
  - **Brainpool curves** (RFC 5639): `ECDH.brainpoolP256r1()`,
    `ECDH.brainpoolP384r1()` and `ECDH.brainpoolP512r1()`, and the same
    on `ECDSA` with SHA-256, SHA-384 and SHA-512
    ([#47](https://github.com/bitanon/cipherlib/issues/47)), with the
    calls, options and key encodings of the NIST curves. Keys are 32, 48
    and 64 bytes. On the VM they run at 6 to 36 times the speed of
    `pointycastle`.
  - **Schnorr signatures** (BIP 340): `Schnorr()`, as in Bitcoin's
    Taproot, with 32-byte public keys, the x of a point, and 64-byte
    signatures. A nonce takes 32 random bytes, or none with
    `deterministic: true`.
  - **Digests and recovery in ECDSA**, on every curve: `signDigest` and
    `verifyDigest` take a digest made elsewhere, such as Bitcoin's double
    SHA-256 or Ethereum's Keccak-256. With `recoverable: true` a signature
    ends in the recovery id of SEC 1, section 4.1.6, and
    `recoverPublicKey` and `recoverPublicKeyFromDigest` give back the
    public key from such a signature.
  - **Keys in DER and PEM** for `ECDH`, `ECDSA`, `Ed25519` and `X25519`:
    `publicKeyToDer`, `publicKeyToPem`, `privateKeyToDer`,
    `privateKeyToPem` and the four `From` calls that read them back to raw
    key bytes. Public keys are SubjectPublicKeyInfo (RFC 5480, RFC 8410)
    and private keys PKCS #8, byte for byte what OpenSSL writes; ECDH and
    ECDSA also read the `EC PRIVATE KEY` of SEC 1, and write it with
    `sec1: true`. A key is checked as it is read: one of another algorithm
    or curve, a curve given by its parameters, a point off the curve, or a
    private key that holds another key's public key throws an
    `ArgumentError`.
  - **RSA keys** (RFC 8017, FIPS 186-5): `RSA.keygen()`, `RSAPrivateKey`
    and `RSAPublicKey`
    ([#49](https://github.com/bitanon/cipherlib/issues/49)), the keys of
    the RSA signatures and RSA encryption below. `keygen` makes a pair of
    2048, 3072 (the default) or 4096 bits with the exponent 65537, as FIPS
    186-5, appendix A.1.3, does; that takes six to eight times longer on
    the web than on the VM. Keys are read and written in DER and PEM, as
    PKCS #8, SubjectPublicKeyInfo and PKCS #1, from 1024 to 8192 bits; a
    private key whose numbers do not fit together is refused, and
    `dispose()` zeroes it. The arithmetic is cipherlib's own and runs in a
    time that depends on the size of a key, not on its value: Montgomery
    products, a fixed window, a blinded input and a checked result.
  - **RSA signatures** (RFC 8017): `RSAPSS(sha256)`, which is RSASSA-PSS,
    and `RSAPKCS1(sha256)`, which is RSASSA-PKCS1-v1_5
    ([#50](https://github.com/bitanon/cipherlib/issues/50)), the `PS256`
    and `RS256` families of JWT, with SHA-256, SHA-384 or SHA-512. SHA-1
    verifies old signatures and does not sign. A PSS salt is as long as
    the digest, or `saltLength` bytes from 0 to that, and MGF1 uses the
    hash of the message. `signDigest` and `verifyDigest` take a digest
    made elsewhere. PKCS1 verifies by building the one encoding a message
    has and comparing all of it, so a signature with a loose encoding is
    refused.
  - **RSA encryption** (RFC 8017, RFC 9690): `RSAOAEP(sha256)`, which is
    RSAES-OAEP, and `RSAKEM(sha256)`, which is RSA-KEM
    ([#51](https://github.com/bitanon/cipherlib/issues/51)). RSAES-OAEP
    encrypts a short message, such as the key of an AEAD, with SHA-256,
    SHA-384 or SHA-512, or SHA-1 for the `RSA-OAEP` of JWE; `mgf1Hash`
    sets another hash for MGF1, and a `label` binds a ciphertext to its
    use. `decrypt` throws one `AuthenticationException` whatever is wrong
    with a ciphertext, after reading all of its padding. RSA-KEM derives a
    secret of `secretSize` bytes with KDF3, or with KDF2 by `RSAKEM.kdf2`;
    it takes key objects, so it is not a `KEMBase`. RSAES-PKCS1-v1_5
    encryption is left out, as its decryption is a padding oracle.
  - **Finite-field Diffie-Hellman** (RFC 7919, RFC 3526):
    `DH.ffdhe2048()` to `DH.ffdhe8192()`, the groups TLS names, and
    `DH.modp2048()` to `DH.modp8192()`, the MODP groups 14 to 18 of SSH and
    IKE ([#48](https://github.com/bitanon/cipherlib/issues/48)), with the
    calls of `ECDH`. Public keys and secrets are as long as the prime, and
    a secret keeps its leading zeros, as TLS 1.3 takes it. `keygen` makes a
    short exponent of the size RFC 7919 gives, 29 to 50 bytes, and a
    private key as long as the prime is taken too. `sharedSecret` refuses a
    public key outside 2 to p - 2 or not of order q, the full validation of
    SP 800-56A. It runs on the arithmetic of the RSA keys, in a time that
    depends on the length of a private key and not on its value.
  - **HPKE** (RFC 9180): `HPKE(kem:, kdf:, aead:)`, Hybrid Public Key
    Encryption ([#44](https://github.com/bitanon/cipherlib/issues/44)),
    the encryption to a public key of MLS, TLS Encrypted Client Hello and
    Oblivious HTTP. A suite is `HPKEKEM.x25519`, `p256`, `p384` or `p521`
    with `HPKEKDF.sha256`, `sha384` or `sha512` and `HPKEAEAD.aes128gcm`,
    `aes256gcm`, `chacha20poly1305` or `exportOnly`. `seal` returns the
    encapsulated key `enc` and the cipher text of one message, and `open`
    takes them; `sender` and `recipient` make an `HPKESender` and an
    `HPKERecipient`, a context for several messages in order that also
    exports secrets with `export`. A `psk` of 32 bytes or more with its
    `pskId` selects the PSK mode, and `keygen` makes a key pair, also by
    DeriveKeyPair from a seed. It follows the RFC as its revision,
    draft-ietf-hpke-hpke-06, keeps it: the Auth and AuthPSK modes, which
    the revision removes, are not included.
  - **ECVRF** (RFC 9381): `ECVRF.p256Tai()`, `ECVRF.p256Sswu()`,
    `ECVRF.edwards25519Tai()` and `ECVRF.edwards25519Ell2()`, the four
    suites of the verifiable random function on an elliptic curve
    ([#45](https://github.com/bitanon/cipherlib/issues/45)). `prove` makes
    the proof of an input under a private key, `proofToHash` gives its
    output, and `verify` returns that output for a proof that holds under
    the public key, and `null` for any other. The keys are those of
    `ECDSA.p256()` and of `Ed25519()`, and `verify` validates the public
    key. The SSWU and ELL2 suites hash the input to the curve by the maps
    of RFC 9380, in the same steps for every input; try-and-increment
    takes a time that depends on the input, never on the key.
- ⚡ **Performance**
  - `ECDH` and `ECDSA` on P-384 run about 60 times faster in programs that
    are not compiled ahead of time, such as `dart run`, `dart test` and
    Flutter's debug mode. The compiled speed and the output are the same.
  - `ECDSA` verification on P-384 is about 15% faster on the VM: the two
    public scalars run as signed sliding digits over tables of odd
    multiples, and the table of the generator is made once, on first use.
- 📝 **Documentation**
  - Explain how input event sizes affect streaming memory use, what a
    full byte comparison guarantees, and which versions receive security
    fixes.
- 📦 **Dependencies**
  - Bump `hashlib` to `^4.2.6`. Keys read and write PEM with the codec
    of convertlib, and HKDF, HMAC, SHA-1 and SHA-2 are faster.

# 0.11.0

Key agreement and signatures, post-quantum included: X25519, ECDH and ECDSA
on P-384, Ed25519, ML-DSA, the hybrid KEMs X-Wing and MLKEM1024-P384, and
six more AES modes.

- ✨ **New**
  - **X25519** (RFC 7748): `const X25519()`, key agreement on Curve25519
    ([#19](https://github.com/bitanon/cipherlib/issues/19)).
    `sharedSecret` throws an `ArgumentError` for a public key of small
    order, which would make the secret all zero. On the VM, `keygen` runs
    at about 18x the speed of `cryptography`, and `sharedSecret` at about
    7x.
  - **ECDH and ECDSA on P-384** (NIST SP 800-56A, FIPS 186-5):
    `ECDH.p384()` and `ECDSA.p384()`
    ([#37](https://github.com/bitanon/cipherlib/issues/37)). Public keys
    are SEC 1 points of 97 bytes, or 49 compressed, and a 56-byte seed
    makes a key as FIPS 186-5, appendix A.2.1, does. ECDSA signs with
    SHA-384 and returns r then s, 96 bytes, or DER with `der: true`. Its
    nonces are RFC 6979's with 48 random bytes added, so that neither a
    weak random generator nor a fault gives the key away;
    `deterministic: true` is plain RFC 6979.
  - **Ed25519** (RFC 8032): `const Ed25519()` and `const Ed25519ph()`
    ([#43](https://github.com/bitanon/cipherlib/issues/43)), with
    Ed25519ctx for a `context` of 1 to 255 bytes. Signing is deterministic,
    as RFC 8032 defines it; `deterministic: false` adds 32 random bytes to
    the nonce. `sign` and `publicKey` also take the 64-byte private key of
    libsodium, Go and OpenSSH, and check its public half. `verify` takes
    libsodium's rules: canonical encodings, no point of small order, and
    the cofactored check. `Ed25519ph` signs the SHA-512 digest, with
    `signDigest` and `verifyDigest` for one made elsewhere. On the VM it
    runs at 24-36x the speed of `cryptography`.
  - **ML-DSA** (FIPS 204), the post-quantum signature NIST made of
    CRYSTALS-Dilithium: `MLDSA.dsa44()`, `dsa65()` and `dsa87()`
    ([#26](https://github.com/bitanon/cipherlib/issues/26)), with a
    `context` of up to 255 bytes. Each signature mixes in 32 random bytes,
    the hedged form of FIPS 204; `deterministic: true` leaves them out. The
    private key is the expanded form of FIPS 204, and `keygen(seed:)` takes
    the 32-byte seed to store instead. `HashMLDSA.dsa65(sha512)`, `dsa44`
    and `dsa87` are HashML-DSA, the pre-hash form, with any of the twelve
    hashes NIST tests it with, and `signDigest` and `verifyDigest`; another
    hash throws an `ArgumentError` at first use. On the VM it runs at about
    15-20x the speed of `pqcrypto`.
  - `SignatureBase`, which `ECDSA`, `Ed25519` and `MLDSA` extend, declares
    `keygen`, `publicKey`, `sign`, `verify` and the sizes, so code that
    takes one works with any. Each `verify` returns `false` for a signature
    that does not verify, and throws an `ArgumentError` for a public key it
    refuses. `KeyPair` holds the keys that `X25519`, `ECDH` and every
    signature scheme make.
  - **X-Wing** (draft-connolly-cfrg-xwing-kem-11): `const XWing()`, a
    hybrid post-quantum KEM of ML-KEM-768 and X25519, whose shared secret
    stays safe while either holds. As the draft says, it does not refuse an
    X25519 point of small order, and `decaps` never throws for a cipher
    text of the right length.
  - **MLKEM1024-P384** (draft-irtf-cfrg-concrete-hybrid-kems-04):
    `const MLKEM1024P384()`
    ([#38](https://github.com/bitanon/cipherlib/issues/38)), ML-KEM-1024
    with ECDH on P-384. `encaps` and `decaps` throw an `ArgumentError` for
    a P-384 half that is not on the curve. Both hybrids extend `KEMBase`
    like `MLKEM`, with a 32-byte seed as the decapsulation key.
  - **AES-SIV** (RFC 5297): `AES.siv(key)`
    ([#2](https://github.com/bitanon/cipherlib/issues/2)), for a key whose
    nonces might repeat, or that has none: `nonceSize: 0` makes it
    deterministic. The key is 32, 48 or 64 bytes, its CMAC half first, and
    the 16-byte tag goes in front. It takes one `aad`, not RFC 5297's list;
    `seal` and `open` need a nonce of 12 bytes or more.
  - **AES-EAX**: `AES(key).eax()`
    ([#3](https://github.com/bitanon/cipherlib/issues/3)), counter mode
    with a CMAC tag, a nonce of 16 bytes (`nonceSize` 1 or more) and a tag
    of 4 to 16 bytes. It has `encryptor` and `unverifiedDecryptor`.
  - **AES-OCB** (RFC 7253): `AES(key).ocb()`
    ([#5](https://github.com/bitanon/cipherlib/issues/5)), the one-pass
    mode that OpenPGP requires, with a nonce of 15 bytes (`nonceSize` 1 to 15) and a tag of 8 to 16 bytes. SIV, EAX and OCB have `sealer` and
    `opener`, which the stream format names `AES-SIV`, `AES-EAX` and
    `AES-OCB`.
  - **AES-CMAC** (RFC 4493): `AES(key).cmac()`, a `hashlib` MAC with
    `sign`, `verify`, `createSink` and `bind`, and a tag of 4 to 16 bytes;
    `cmac(tagSize: 12)` is AES-CMAC-96 (RFC 4494).
  - **AES key wrap** (RFC 3394, RFC 5649): `AES(key).kw()` and `kwp()`
    ([#14](https://github.com/bitanon/cipherlib/issues/14)). `AESKW` wraps
    a multiple of 8 bytes, at least 16, and `AESKWP` any length from 1
    byte; `unwrap` throws an `AuthenticationException` for a changed byte
    or a wrong key.
  - **AES-FF1** (NIST SP 800-38G): `AES(key).ff1()`
    ([#13](https://github.com/bitanon/cipherlib/issues/13)),
    format-preserving encryption of numerals into numerals of the same
    length, such as a card number into another. It takes a `radix` of 2 to
    256, with numerals as bytes, or an `alphabet` for `encryptString`, and
    a tweak in each call. A message is at most 4096 numerals, and at least
    enough for a million values.
- ⚡ **Performance** (on the VM, against 0.10.0 on the same machine)
  - `MLKEM`: 1.28-1.43x faster at every set; ML-KEM-768 key generation,
    encapsulation and decapsulation take 37, 42 and 55 µs, where they took
    49, 59 and 76. The output is the same.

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
